//! Opt-in authenticated QKP admin session. Live authorization negatives run in
//! the disposable C loopback fixture via `qkp_admin_negative`.
use std::cell::Cell;
use std::ffi::{c_char, c_int, c_uint, CString};
use std::marker::PhantomData;
use std::ptr::{self, NonNull};

const MAX_BYTES: usize = 64 * 1024 * 1024; // include/qihse_qkp.h
const MAX_ARGS: usize = 65536;
// shortcut: 64 levels and 65536 values per reply; raise only for an audited larger admin reply.
const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 65536;

#[repr(C)]
struct QkpClient { _opaque: [u8; 0] }

#[link(name = "qihse")]
unsafe extern "C" {
    fn qihse_qkp_admin_open_strict_peer(
        host: *const c_char, port: u16, node_id: *const c_char,
        identity_dir: *const c_char, trusted_pub_path: *const c_char,
        expected_server_node_id: *const c_char, expected_server_dsa_pub_path: *const c_char,
        timeout_ms: c_uint, out: *mut *mut QkpClient, err: *mut c_char, cap: usize,
    ) -> c_int;
    fn qihse_qkp_admin_command(
        client: *mut QkpClient, argc: usize, argv: *const *const c_char,
        lengths: *const usize, reply: *mut *mut c_char, reply_len: *mut usize,
        err: *mut c_char, cap: usize,
    ) -> c_int;
    fn qihse_qkp_admin_close(client: *mut QkpClient);
    fn qihse_qkp_admin_free(ptr: *mut std::ffi::c_void);
}

/// Local handshake label and separately pinned, signed remote identity.
/// `timeout_ms` bounds each socket wait, not DNS resolution or the whole operation.
#[derive(Clone, Copy)]
pub struct AdminConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub client_node_id: &'a str,
    pub identity_dir: &'a str,
    pub trusted_pub_path: &'a str,
    pub expected_server_node_id: &'a str,
    pub expected_server_dsa_pub_path: &'a str,
    pub timeout_ms: u32,
}

/// Explicit user principal; possession of a QKP key never substitutes for AUTH.
pub struct AdminCredentials<'a> {
    pub user: &'a str,
    pub password: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdminError {
    Invalid(&'static str),
    InvalidInput,
    /// Native classes: 2 configuration, 3 connection/handshake/pin, 5 command.
    Native(i32),
    AuthRejected,
    /// Server-side RESP error; its text is intentionally not exposed.
    Denied,
    Protocol,
}

/// Decoded RESP2 reply from an authenticated admin command. Simple and bulk strings
/// are both bytes; null bulk strings and null arrays are both `Null`.
#[derive(Debug, PartialEq, Eq)]
pub enum AdminValue {
    Bytes(Vec<u8>),
    Integer(i64),
    Null,
    Array(Vec<AdminValue>),
}

struct RespParser<'a> {
    bytes: &'a [u8],
    offset: usize,
    nodes: usize,
    denied: bool,
}

impl RespParser<'_> {
    fn line(&mut self) -> Result<&[u8], AdminError> {
        let start = self.offset;
        while self.offset < self.bytes.len() {
            if self.bytes[self.offset] == b'\n' { return Err(AdminError::Protocol); }
            if self.bytes[self.offset] == b'\r' {
                let end = self.offset;
                if self.bytes.get(end..end + 2) != Some(&b"\r\n"[..]) {
                    return Err(AdminError::Protocol);
                }
                self.offset = end + 2;
                return Ok(&self.bytes[start..end]);
            }
            self.offset += 1;
        }
        Err(AdminError::Protocol)
    }

    fn length(&mut self) -> Result<Option<usize>, AdminError> {
        let line = self.line()?;
        if line == b"-1" { return Ok(None); }
        if line.is_empty() || !line.iter().all(u8::is_ascii_digit) {
            return Err(AdminError::Protocol);
        }
        let value = std::str::from_utf8(line).map_err(|_| AdminError::Protocol)?
            .parse::<usize>().map_err(|_| AdminError::Protocol)?;
        if value > MAX_BYTES { return Err(AdminError::Protocol); }
        Ok(Some(value))
    }

    fn value(&mut self, depth: usize) -> Result<AdminValue, AdminError> {
        if depth > MAX_DEPTH || self.nodes >= MAX_NODES {
            return Err(AdminError::Protocol);
        }
        self.nodes += 1;
        let marker = *self.bytes.get(self.offset).ok_or(AdminError::Protocol)?;
        self.offset += 1;
        match marker {
            b'+' => Ok(AdminValue::Bytes(self.line()?.to_vec())),
            b'-' => { self.line()?; self.denied = true; Ok(AdminValue::Null) },
            b':' => {
                let line = self.line()?;
                let digits = line.strip_prefix(b"-").unwrap_or(line);
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return Err(AdminError::Protocol);
                }
                let n = std::str::from_utf8(line).map_err(|_| AdminError::Protocol)?
                    .parse::<i64>().map_err(|_| AdminError::Protocol)?;
                Ok(AdminValue::Integer(n))
            }
            b'$' => match self.length()? {
                None => Ok(AdminValue::Null),
                Some(n) => {
                    let end = self.offset.checked_add(n).ok_or(AdminError::Protocol)?;
                    if self.bytes.get(end..end + 2) != Some(&b"\r\n"[..]) {
                        return Err(AdminError::Protocol);
                    }
                    let value = AdminValue::Bytes(self.bytes[self.offset..end].to_vec());
                    self.offset = end + 2;
                    Ok(value)
                }
            },
            b'*' => match self.length()? {
                None => Ok(AdminValue::Null),
                Some(n) => {
                    if n > MAX_NODES - self.nodes || n > self.bytes.len() - self.offset {
                        return Err(AdminError::Protocol);
                    }
                    let mut values = Vec::new();
                    for _ in 0..n { values.push(self.value(depth + 1)?); }
                    Ok(AdminValue::Array(values))
                }
            },
            _ => Err(AdminError::Protocol),
        }
    }
}

fn parse_reply(bytes: &[u8]) -> Result<AdminValue, AdminError> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES { return Err(AdminError::Protocol); }
    let mut parser = RespParser { bytes, offset: 0, nodes: 0, denied: false };
    // Consume the complete frame, including siblings after a nested server error.
    let value = parser.value(0)?;
    if parser.offset != bytes.len() { return Err(AdminError::Protocol); }
    if parser.denied { Err(AdminError::Denied) } else { Ok(value) }
}

impl AdminConfig<'_> {
    fn validated(&self, credentials: &AdminCredentials<'_>) -> Result<[CString; 6], AdminError> {
        if self.port == 0 || self.timeout_ms == 0 || self.timeout_ms > i32::MAX as u32 {
            return Err(AdminError::Invalid("port or timeout"));
        }
        if self.client_node_id.len() > 64 || self.expected_server_node_id.len() > 64 {
            return Err(AdminError::Invalid("node label too long"));
        }
        if credentials.user.is_empty() || credentials.user.as_bytes().contains(&0)
            || credentials.password.is_empty() {
            return Err(AdminError::Invalid("paired nonempty user/password required"));
        }
        let values = [self.host, self.client_node_id, self.identity_dir,
            self.trusted_pub_path, self.expected_server_node_id,
            self.expected_server_dsa_pub_path];
        let mut strings = Vec::with_capacity(values.len());
        for value in values {
            if value.is_empty() { return Err(AdminError::Invalid("empty connection argument")); }
            strings.push(CString::new(value).map_err(|_| AdminError::Invalid("NUL in connection argument"))?);
        }
        Ok(strings.try_into().expect("six validated arguments"))
    }
}

trait Backend {
    unsafe fn open(fields: &[CString; 6], port: u16, timeout: u32, out: *mut *mut QkpClient) -> c_int;
    unsafe fn command(client: *mut QkpClient, argv: &[*const c_char], lengths: &[usize],
                      reply: *mut *mut c_char, len: *mut usize) -> c_int;
    unsafe fn close(client: *mut QkpClient);
    unsafe fn free(reply: *mut c_char);
}

struct Native;
impl Backend for Native {
    unsafe fn open(f: &[CString; 6], port: u16, timeout: u32, out: *mut *mut QkpClient) -> c_int {
        let mut err = [0 as c_char; 256];
        qihse_qkp_admin_open_strict_peer(f[0].as_ptr(), port, f[1].as_ptr(), f[2].as_ptr(),
            f[3].as_ptr(), f[4].as_ptr(), f[5].as_ptr(), timeout as c_uint,
            out, err.as_mut_ptr(), err.len())
    }
    unsafe fn command(client: *mut QkpClient, argv: &[*const c_char], lengths: &[usize],
                      reply: *mut *mut c_char, len: *mut usize) -> c_int {
        let mut err = [0 as c_char; 256];
        qihse_qkp_admin_command(client, argv.len(), argv.as_ptr(), lengths.as_ptr(),
            reply, len, err.as_mut_ptr(), err.len())
    }
    unsafe fn close(client: *mut QkpClient) { qihse_qkp_admin_close(client); }
    unsafe fn free(reply: *mut c_char) { qihse_qkp_admin_free(reply.cast()); }
}

struct Session<B: Backend> {
    client: Option<NonNull<QkpClient>>,
    backend: PhantomData<B>,
    // Do not share a synchronous native session across callers.
    single_caller: PhantomData<Cell<()>>,
}

impl<B: Backend> Session<B> {
    fn connect(config: AdminConfig<'_>, credentials: AdminCredentials<'_>) -> Result<Self, AdminError> {
        let fields = config.validated(&credentials)?;
        let mut client = ptr::null_mut();
        let rc = unsafe { B::open(&fields, config.port, config.timeout_ms, &mut client) };
        if rc != 0 {
            if !client.is_null() { unsafe { B::close(client) }; }
            return Err(AdminError::Native(rc));
        }
        let client = NonNull::new(client).ok_or(AdminError::Protocol)?;
        let mut session = Self { client: Some(client), backend: PhantomData, single_caller: PhantomData };
        // AUTH must use the same sealed client; rejected sessions never escape.
        let auth = session.command_raw(&[b"AUTH", credentials.user.as_bytes(), credentials.password])
            .map_err(|e| if e == AdminError::Denied { AdminError::AuthRejected } else { e })?;
        if auth != b"+OK\r\n" { return Err(AdminError::AuthRejected); }
        Ok(session)
    }

    fn command_raw(&mut self, args: &[&[u8]]) -> Result<Vec<u8>, AdminError> {
        self.command_raw_with(args, |bytes| {
            if bytes[0] == b'-' { Err(AdminError::Denied) } else { Ok(bytes.to_vec()) }
        })
    }

    fn command_raw_with<T>(&mut self, args: &[&[u8]],
                           decode: impl FnOnce(&[u8]) -> Result<T, AdminError>) -> Result<T, AdminError> {
        let client = self.client.ok_or(AdminError::Protocol)?;
        let mut cap = 64usize;
        if args.is_empty() || args.len() > MAX_ARGS { return Err(AdminError::Invalid("argument count")); }
        for arg in args {
            cap = cap.checked_add(32).and_then(|n| n.checked_add(arg.len()))
                .filter(|&n| n <= MAX_BYTES).ok_or(AdminError::Invalid("command too large"))?;
        }
        let argv: Vec<*const c_char> = args.iter().map(|arg| arg.as_ptr().cast()).collect();
        let lengths: Vec<usize> = args.iter().map(|arg| arg.len()).collect();
        let mut reply = ptr::null_mut();
        let mut len = 0usize;
        let rc = unsafe { B::command(client.as_ptr(), &argv, &lengths, &mut reply, &mut len) };
        // Native allocates replies on both success and failure; free before any return.
        let result = if rc != 0 { Err(AdminError::Native(rc)) }
            else if reply.is_null() || len == 0 || len > MAX_BYTES { Err(AdminError::Protocol) }
            else {
                let bytes = unsafe { std::slice::from_raw_parts(reply.cast::<u8>(), len) };
                decode(bytes)
            };
        if !reply.is_null() { unsafe { B::free(reply) }; }
        if matches!(result, Err(AdminError::Native(_) | AdminError::Protocol)) { self.close(); }
        result
    }

    fn execute(&mut self, args: &[&[u8]]) -> Result<AdminValue, AdminError> {
        self.command_raw_with(args, parse_reply)
    }

    fn close(&mut self) {
        if let Some(client) = self.client.take() { unsafe { B::close(client.as_ptr()) }; }
    }
}
impl<B: Backend> Drop for Session<B> { fn drop(&mut self) { self.close(); } }

trait Execute {
    fn exec(&mut self, args: &[&[u8]]) -> Result<AdminValue, AdminError>;
}

impl Execute for AdminSession {
    fn exec(&mut self, args: &[&[u8]]) -> Result<AdminValue, AdminError> {
        self.execute(args)
    }
}

#[cfg(test)]
impl<B: Backend> Execute for Session<B> {
    fn exec(&mut self, args: &[&[u8]]) -> Result<AdminValue, AdminError> {
        self.execute(args)
    }
}

/// Authenticated, strictly pinned native session. No implicit reconnect or retry.
pub struct AdminSession { inner: Session<Native> }
impl AdminSession {
    pub fn connect(config: AdminConfig<'_>, credentials: AdminCredentials<'_>) -> Result<Self, AdminError> {
        Session::connect(config, credentials).map(|inner| Self { inner })
    }
    /// Send binary-safe arguments over this authenticated session; receive a bounded
    /// raw RESP reply. Server errors return `Denied` without their payload.
    pub fn command(&mut self, args: &[&[u8]]) -> Result<Vec<u8>, AdminError> {
        self.inner.command_raw(args)
    }
    /// Decode one complete RESP2 frame using the same pinned, authenticated client.
    /// Nested server errors return `Denied` without exposing their text or siblings.
    pub fn execute(&mut self, args: &[&[u8]]) -> Result<AdminValue, AdminError> {
        self.inner.execute(args)
    }
    /// Fetch one key as binary bytes, or `None` for a null reply.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, AdminError> {
        get_bytes(self.execute(&[b"GET", key])?)
    }
    /// Fetch keys in order; each null reply becomes `None`. Empty key lists are invalid.
    pub fn mget(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, AdminError> {
        if keys.is_empty() { return Err(AdminError::Invalid("empty MGET")); }
        if keys.len() >= MAX_ARGS { return Err(AdminError::Invalid("argument count")); }
        let mut args = Vec::with_capacity(keys.len() + 1);
        args.push(b"MGET".as_slice());
        args.extend_from_slice(keys);
        mget_bytes(self.execute(&args)?, keys.len())
    }
    pub fn ping(&mut self) -> Result<Vec<u8>, AdminError> {
        ping_with(self)
    }
    pub fn set(&mut self, key: &[u8], value: &[u8]) -> Result<(), AdminError> {
        set_with(self, key, value)
    }
    pub fn set_px(&mut self, key: &[u8], value: &[u8], px_ms: u64) -> Result<(), AdminError> {
        set_px_with(self, key, value, px_ms)
    }
    pub fn delete(&mut self, keys: &[&[u8]]) -> Result<i64, AdminError> {
        delete_with(self, keys)
    }
    pub fn exists(&mut self, keys: &[&[u8]]) -> Result<i64, AdminError> {
        exists_with(self, keys)
    }
    pub fn pttl(&mut self, key: &[u8]) -> Result<i64, AdminError> {
        pttl_with(self, key)
    }
    pub fn ttl(&mut self, key: &[u8]) -> Result<i64, AdminError> {
        ttl_with(self, key)
    }
    pub fn dbsize(&mut self) -> Result<i64, AdminError> {
        dbsize_with(self)
    }
    pub fn keys(&mut self, pattern: &[u8]) -> Result<Vec<Vec<u8>>, AdminError> {
        keys_with(self, pattern)
    }
    pub fn scan(&mut self, cursor: u64, pattern: Option<&[u8]>, count: Option<usize>) -> Result<(u64, Vec<Vec<u8>>), AdminError> {
        scan_with(self, cursor, pattern, count)
    }
    pub fn hset(&mut self, key: &[u8], field: &[u8], value: &[u8]) -> Result<i64, AdminError> {
        hset_with(self, key, field, value)
    }
    pub fn hget(&mut self, key: &[u8], field: &[u8]) -> Result<Option<Vec<u8>>, AdminError> {
        hget_with(self, key, field)
    }
    pub fn hgetall(&mut self, key: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, AdminError> {
        hgetall_with(self, key)
    }
    pub fn close(&mut self) { self.inner.close(); }
}

fn ping_with<E: Execute + ?Sized>(session: &mut E) -> Result<Vec<u8>, AdminError> {
    expect_bytes(session.exec(&[b"PING"])?)
}

fn set_with<E: Execute + ?Sized>(session: &mut E, key: &[u8], value: &[u8]) -> Result<(), AdminError> {
    expect_ok(session.exec(&[b"SET", key, value])?)
}

fn set_px_with<E: Execute + ?Sized>(session: &mut E, key: &[u8], value: &[u8], px_ms: u64) -> Result<(), AdminError> {
    if px_ms == 0 { return Err(AdminError::InvalidInput); }
    let px = px_ms.to_string();
    expect_ok(session.exec(&[b"SET", key, value, b"PX", px.as_bytes()])?)
}

fn key_list_cmd<E: Execute + ?Sized>(session: &mut E, cmd: &[u8], keys: &[&[u8]]) -> Result<i64, AdminError> {
    if keys.is_empty() { return Err(AdminError::InvalidInput); }
    if keys.len() >= MAX_ARGS { return Err(AdminError::Invalid("argument count")); }
    let mut args = Vec::with_capacity(keys.len() + 1);
    args.push(cmd);
    args.extend_from_slice(keys);
    expect_integer(session.exec(&args)?)
}

fn delete_with<E: Execute + ?Sized>(session: &mut E, keys: &[&[u8]]) -> Result<i64, AdminError> {
    key_list_cmd(session, b"DEL", keys)
}

fn exists_with<E: Execute + ?Sized>(session: &mut E, keys: &[&[u8]]) -> Result<i64, AdminError> {
    key_list_cmd(session, b"EXISTS", keys)
}

fn pttl_with<E: Execute + ?Sized>(session: &mut E, key: &[u8]) -> Result<i64, AdminError> {
    expect_integer(session.exec(&[b"PTTL", key])?)
}

fn ttl_with<E: Execute + ?Sized>(session: &mut E, key: &[u8]) -> Result<i64, AdminError> {
    expect_integer(session.exec(&[b"TTL", key])?)
}

fn dbsize_with<E: Execute + ?Sized>(session: &mut E) -> Result<i64, AdminError> {
    expect_integer(session.exec(&[b"DBSIZE"])?)
}

fn keys_with<E: Execute + ?Sized>(session: &mut E, pattern: &[u8]) -> Result<Vec<Vec<u8>>, AdminError> {
    expect_bytes_array(session.exec(&[b"KEYS", pattern])?)
}

fn scan_with<E: Execute + ?Sized>(session: &mut E, cursor: u64, pattern: Option<&[u8]>, count: Option<usize>) -> Result<(u64, Vec<Vec<u8>>), AdminError> {
    if count == Some(0) { return Err(AdminError::InvalidInput); }
    let cursor_str = cursor.to_string();
    let count_str = count.map(|c| c.to_string());
    let mut args: Vec<&[u8]> = Vec::with_capacity(6);
    args.push(b"SCAN");
    args.push(cursor_str.as_bytes());
    if let Some(pat) = pattern {
        args.push(b"MATCH");
        args.push(pat);
    }
    if let Some(ref cnt) = count_str {
        args.push(b"COUNT");
        args.push(cnt.as_bytes());
    }
    expect_scan_reply(session.exec(&args)?)
}

fn hset_with<E: Execute + ?Sized>(session: &mut E, key: &[u8], field: &[u8], value: &[u8]) -> Result<i64, AdminError> {
    expect_integer(session.exec(&[b"HSET", key, field, value])?)
}

fn hget_with<E: Execute + ?Sized>(session: &mut E, key: &[u8], field: &[u8]) -> Result<Option<Vec<u8>>, AdminError> {
    get_bytes(session.exec(&[b"HGET", key, field])?)
}

fn hgetall_with<E: Execute + ?Sized>(session: &mut E, key: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, AdminError> {
    expect_pairs(session.exec(&[b"HGETALL", key])?)
}

fn expect_bytes(value: AdminValue) -> Result<Vec<u8>, AdminError> {
    match value {
        AdminValue::Bytes(bytes) => Ok(bytes),
        _ => Err(AdminError::Protocol),
    }
}

fn expect_ok(value: AdminValue) -> Result<(), AdminError> {
    match value {
        AdminValue::Bytes(bytes) if bytes == b"OK" => Ok(()),
        _ => Err(AdminError::Protocol),
    }
}

fn expect_integer(value: AdminValue) -> Result<i64, AdminError> {
    match value {
        AdminValue::Integer(n) => Ok(n),
        _ => Err(AdminError::Protocol),
    }
}

fn expect_bytes_array(value: AdminValue) -> Result<Vec<Vec<u8>>, AdminError> {
    match value {
        AdminValue::Array(values) => values.into_iter().map(expect_bytes).collect(),
        _ => Err(AdminError::Protocol),
    }
}

fn expect_scan_reply(value: AdminValue) -> Result<(u64, Vec<Vec<u8>>), AdminError> {
    let AdminValue::Array(mut pair) = value else {
        return Err(AdminError::Protocol);
    };
    if pair.len() != 2 {
        return Err(AdminError::Protocol);
    }
    let keys = expect_bytes_array(pair.pop().expect("two elements"))?;
    let AdminValue::Bytes(cursor_bytes) = pair.pop().expect("two elements") else {
        return Err(AdminError::Protocol);
    };
    if cursor_bytes.is_empty() || !cursor_bytes.iter().all(u8::is_ascii_digit) {
        return Err(AdminError::Protocol);
    }
    let next_cursor = std::str::from_utf8(&cursor_bytes)
        .map_err(|_| AdminError::Protocol)?
        .parse::<u64>()
        .map_err(|_| AdminError::Protocol)?;
    Ok((next_cursor, keys))
}

fn expect_pairs(value: AdminValue) -> Result<Vec<(Vec<u8>, Vec<u8>)>, AdminError> {
    let AdminValue::Array(values) = value else {
        return Err(AdminError::Protocol);
    };
    if values.len() % 2 != 0 {
        return Err(AdminError::Protocol);
    }
    let mut pairs = Vec::with_capacity(values.len() / 2);
    let mut iter = values.into_iter();
    while let Some(field) = iter.next() {
        let val = iter.next().expect("even length");
        pairs.push((expect_bytes(field)?, expect_bytes(val)?));
    }
    Ok(pairs)
}

fn get_bytes(value: AdminValue) -> Result<Option<Vec<u8>>, AdminError> {
    match value {
        AdminValue::Bytes(bytes) => Ok(Some(bytes)),
        AdminValue::Null => Ok(None),
        _ => Err(AdminError::Protocol),
    }
}

fn mget_bytes(value: AdminValue, count: usize) -> Result<Vec<Option<Vec<u8>>>, AdminError> {
    match value {
        AdminValue::Array(values) if values.len() == count =>
            values.into_iter().map(get_bytes).collect(),
        _ => Err(AdminError::Protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CLOSES: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    struct Mock;
    impl Backend for Mock {
        unsafe fn open(f: &[CString; 6], _: u16, _: u32, out: *mut *mut QkpClient) -> c_int {
            assert_eq!(f[1].to_bytes(), b"client");
            assert_eq!(f[4].to_bytes(), b"server");
            assert_eq!(f[5].to_bytes(), b"server-key");
            *out = Box::into_raw(Box::new(0u8)).cast();
            0
        }
        unsafe fn command(_: *mut QkpClient, argv: &[*const c_char], lengths: &[usize],
                          reply: *mut *mut c_char, len: *mut usize) -> c_int {
            let step = CALLS.fetch_add(1, Ordering::SeqCst);
            if step == 1 || step == 4 {
                assert_eq!(lengths, &[2, 2]);
                assert_eq!(std::slice::from_raw_parts(argv[0].cast::<u8>(), lengths[0]), b"X\0");
                assert_eq!(std::slice::from_raw_parts(argv[1].cast::<u8>(), lengths[1]), b"\xff\r");
            } else {
                assert_eq!(lengths, &[4, 4, 5]);
                assert_eq!(std::slice::from_raw_parts(argv[0].cast::<u8>(), lengths[0]), b"AUTH");
                assert_eq!(std::slice::from_raw_parts(argv[1].cast::<u8>(), lengths[1]), b"user");
                assert_eq!(std::slice::from_raw_parts(argv[2].cast::<u8>(), lengths[2]), b"a\0\r\nb");
            }
            let bytes = if step == 2 { *b"+NO\r\n" } else { *b"+OK\r\n" };
            *reply = Box::into_raw(Box::new(bytes)).cast();
            *len = if step == 4 { MAX_BYTES + 1 } else { 5 };
            if step == 1 { 5 } else { 0 }
        }
        unsafe fn close(client: *mut QkpClient) {
            CLOSES.fetch_add(1, Ordering::SeqCst);
            drop(Box::from_raw(client.cast::<u8>()));
        }
        unsafe fn free(reply: *mut c_char) {
            FREES.fetch_add(1, Ordering::SeqCst);
            drop(Box::from_raw(reply.cast::<[u8; 5]>()));
        }
    }
    struct Reject;
    static REJECT_CALLS: AtomicUsize = AtomicUsize::new(0);
    impl Backend for Reject {
        unsafe fn open(_: &[CString; 6], _: u16, _: u32, out: *mut *mut QkpClient) -> c_int {
            *out = Box::into_raw(Box::new(0u8)).cast();
            0
        }
        unsafe fn command(_: *mut QkpClient, _: &[*const c_char], _: &[usize],
                          reply: *mut *mut c_char, len: *mut usize) -> c_int {
            let bytes = if REJECT_CALLS.fetch_add(1, Ordering::SeqCst) == 1 {
                *b"-BAD\r\n"
            } else { *b"+OK\r\n\0" };
            *reply = Box::into_raw(Box::new(bytes)).cast();
            *len = if bytes[0] == b'-' { 6 } else { 5 };
            0
        }
        unsafe fn close(client: *mut QkpClient) { drop(Box::from_raw(client.cast::<u8>())); }
        unsafe fn free(reply: *mut c_char) { drop(Box::from_raw(reply.cast::<[u8; 6]>())); }
    }
    #[test]
    fn get_mget_shape_mapping_is_binary_safe_and_exact() {
        assert_eq!(get_bytes(AdminValue::Bytes(vec![0, 255])), Ok(Some(vec![0, 255])));
        assert_eq!(get_bytes(AdminValue::Bytes(vec![])), Ok(Some(vec![])));
        assert_eq!(get_bytes(AdminValue::Null), Ok(None));
        for value in [AdminValue::Integer(0), AdminValue::Array(vec![])] {
            assert_eq!(get_bytes(value), Err(AdminError::Protocol));
        }
        assert_eq!(mget_bytes(AdminValue::Array(vec![
            AdminValue::Null, AdminValue::Bytes(vec![0, 255]), AdminValue::Bytes(vec![]),
        ]), 3), Ok(vec![None, Some(vec![0, 255]), Some(vec![])]));
        for value in [
            AdminValue::Null, AdminValue::Bytes(vec![]), AdminValue::Integer(3),
            AdminValue::Array(vec![]),
            AdminValue::Array(vec![AdminValue::Null, AdminValue::Integer(1)]),
            AdminValue::Array(vec![AdminValue::Array(vec![]), AdminValue::Null]),
            AdminValue::Array(vec![AdminValue::Null, AdminValue::Null, AdminValue::Null]),
        ] {
            assert_eq!(mget_bytes(value, 2), Err(AdminError::Protocol));
        }
    }

    #[test]
    fn typed_resp_nested_binary_null_and_signed_integer() {
        assert_eq!(parse_reply(b"*4\r\n+OK\r\n*3\r\n$2\r\n\0\xff\r\n:-42\r\n$-1\r\n*-1\r\n:0\r\n"),
            Ok(AdminValue::Array(vec![
                AdminValue::Bytes(b"OK".to_vec()),
                AdminValue::Array(vec![AdminValue::Bytes(vec![0, 255]),
                    AdminValue::Integer(-42), AdminValue::Null]),
                AdminValue::Null, AdminValue::Integer(0),
            ])));
        assert_eq!(parse_reply(b"$0\r\n\r\n"), Ok(AdminValue::Bytes(vec![])));
        assert_eq!(parse_reply(b"*-1\r\n"), Ok(AdminValue::Null));
        assert_eq!(parse_reply(b":-9223372036854775808\r\n"), Ok(AdminValue::Integer(i64::MIN)));
    }

    #[test]
    fn typed_resp_malformed_and_excessive_frames_fail_closed() {
        for reply in [
            &b"+OK\r\n+another\r\n"[..], &b"$2\r\nx\r\n"[..], &b"$2\r\nx!\n"[..],
            &b"$-2\r\n"[..], &b"$+1\r\nx\r\n"[..], &b"$18446744073709551616\r\n"[..],
            &b"$67108865\r\n"[..], &b"*65536\r\n"[..], &b"*65535\r\n"[..],
            &b"*18446744073709551616\r\n"[..], &b":9223372036854775808\r\n"[..],
            &b":+1\r\n"[..], &b"+bad\nline\r\n"[..], &b"-secret\nerror\r\n"[..],
            &b"*1\r\n?\r\n"[..], &b"*-2\r\n"[..], &b"+unclosed\r"[..],
            &b"-protected\r\ntrailing"[..], &b"-protected without CRLF"[..],
            &b"*2\r\n-secret\r\n?\r\n"[..],
        ] {
            assert_eq!(parse_reply(reply), Err(AdminError::Protocol));
        }
        let mut deep = b"*1\r\n".repeat(MAX_DEPTH + 1);
        deep.extend_from_slice(b"+ok\r\n");
        assert_eq!(parse_reply(&deep), Err(AdminError::Protocol));
        let mut wide = format!("*{}\r\n", MAX_NODES).into_bytes();
        for _ in 0..MAX_NODES { wide.extend_from_slice(b"+x\r\n"); }
        assert_eq!(parse_reply(&wide), Err(AdminError::Protocol));
    }

    #[test]
    fn typed_resp_errors_never_expose_nested_or_top_level_text() {
        for reply in [&b"-protected top-level\r\n"[..],
                      &b"*3\r\n$6\r\nsecret\r\n*2\r\n+ok\r\n-protected nested\r\n:7\r\n"[..]] {
            let result = parse_reply(reply);
            assert_eq!(result, Err(AdminError::Denied));
            let displayed = format!("{result:?}");
            assert!(!displayed.contains("protected") && !displayed.contains("secret"));
        }
        let reply = b"*3\r\n-error\r\n+later\r\n$2\r\n\0\xff\r\n";
        let mut parser = RespParser { bytes: reply, offset: 0, nodes: 0, denied: false };
        parser.value(0).unwrap();
        assert_eq!(parser.offset, reply.len());
        assert!(parser.denied);
        assert_eq!(parse_reply(reply), Err(AdminError::Denied));
    }

    struct TypedMock;
    static TYPED_CALLS: AtomicUsize = AtomicUsize::new(0);
    static TYPED_FREES: AtomicUsize = AtomicUsize::new(0);
    static TYPED_LAST_LEN: AtomicUsize = AtomicUsize::new(0);
    static TYPED_CLOSES: AtomicUsize = AtomicUsize::new(0);
    impl Backend for TypedMock {
        unsafe fn open(_: &[CString; 6], _: u16, _: u32, out: *mut *mut QkpClient) -> c_int {
            *out = Box::into_raw(Box::new(0u8)).cast();
            0
        }
        unsafe fn command(_: *mut QkpClient, argv: &[*const c_char], lengths: &[usize],
                          reply: *mut *mut c_char, len: *mut usize) -> c_int {
            let step = TYPED_CALLS.fetch_add(1, Ordering::SeqCst);
            if step == 0 {
                assert_eq!(lengths, &[4, 3, 2]);
                assert_eq!(std::slice::from_raw_parts(argv[0].cast::<u8>(), 4), b"AUTH");
                assert_eq!(std::slice::from_raw_parts(argv[1].cast::<u8>(), 3), b"low");
            } else {
                assert_eq!(lengths, &[2, 2]);
                assert_eq!(std::slice::from_raw_parts(argv[0].cast::<u8>(), 2), b"X\0");
                assert_eq!(std::slice::from_raw_parts(argv[1].cast::<u8>(), 2), b"\xff\r");
            }
            let bytes = match step {
                0 => b"+OK\r\n".as_slice(),
                1 => b"*2\r\n$2\r\n\0\xff\r\n:-1\r\n".as_slice(),
                2 => b"*1\r\n-SECRET denied\r\n".as_slice(),
                3 => b"-SECRET without CRLF".as_slice(),
                _ => b"+OK\r\ntrailing".as_slice(),
            };
            *len = bytes.len();
            TYPED_LAST_LEN.store(*len, Ordering::SeqCst);
            *reply = Box::into_raw(bytes.to_vec().into_boxed_slice()).cast::<u8>().cast();
            0
        }
        unsafe fn close(client: *mut QkpClient) {
            TYPED_CLOSES.fetch_add(1, Ordering::SeqCst);
            drop(Box::from_raw(client.cast::<u8>()));
        }
        unsafe fn free(reply: *mut c_char) {
            TYPED_FREES.fetch_add(1, Ordering::SeqCst);
            let len = TYPED_LAST_LEN.load(Ordering::SeqCst);
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(reply.cast::<u8>(), len)));
        }
    }

    #[test]
    fn typed_execute_uses_same_authenticated_client_and_closes_bad_frame() {
        let mut session = Session::<TypedMock>::connect(config(),
            AdminCredentials { user: "low", password: b"pw" }).unwrap();
        assert_eq!(session.execute(&[b"X\0", b"\xff\r"]),
            Ok(AdminValue::Array(vec![AdminValue::Bytes(vec![0, 255]), AdminValue::Integer(-1)])));
        assert_eq!(session.execute(&[b"X\0", b"\xff\r"]), Err(AdminError::Denied));
        assert_eq!(session.execute(&[b"X\0", b"\xff\r"]), Err(AdminError::Protocol));
        assert_eq!(session.execute(&[b"X\0", b"\xff\r"]), Err(AdminError::Protocol));
        assert_eq!(TYPED_CALLS.load(Ordering::SeqCst), 4);
        assert_eq!(TYPED_FREES.load(Ordering::SeqCst), 4);
        assert_eq!(TYPED_CLOSES.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn resp_denial_never_exposes_text_or_reconnects() {
        let creds = AdminCredentials { user: "user", password: b"pw" };
        let mut session = Session::<Reject>::connect(config(), creds).unwrap();
        assert_eq!(session.command_raw(&[b"GET", b"secret"]), Err(AdminError::Denied));
        assert_eq!(session.command_raw(&[b"PING"]), Ok(b"+OK\r\n".to_vec()));
        assert_eq!(REJECT_CALLS.load(Ordering::SeqCst), 3);
    }
    fn config() -> AdminConfig<'static> {
        AdminConfig { host: "127.0.0.1", port: 1, client_node_id: "client", identity_dir: "keys",
            trusted_pub_path: "anchor", expected_server_node_id: "server",
            expected_server_dsa_pub_path: "server-key", timeout_ms: 1 }
    }
    #[test]
    fn exact_auth_on_pinned_client_frees_and_closes() {
        let creds = || AdminCredentials { user: "user", password: b"a\0\r\nb" };
        let mut session = Session::<Mock>::connect(config(), creds()).unwrap();
        assert_eq!(session.command_raw(&[b"X\0", b"\xff\r"]), Err(AdminError::Native(5)));
        assert_eq!(session.command_raw(&[b"X\0"]), Err(AdminError::Protocol));
        drop(session);
        assert_eq!(Session::<Mock>::connect(config(), creds()).err(), Some(AdminError::AuthRejected));
        let mut session = Session::<Mock>::connect(config(), creds()).unwrap();
        assert_eq!(session.command_raw(&[b"X\0", b"\xff\r"]), Err(AdminError::Protocol));
        drop(session);
        assert_eq!(CLOSES.load(Ordering::SeqCst), 3);
        assert_eq!(FREES.load(Ordering::SeqCst), 5);
    }

    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static SCRIPT_QUEUE: RefCell<VecDeque<(Vec<Vec<u8>>, Vec<u8>)>> = const { RefCell::new(VecDeque::new()) };
        static SCRIPT_LAST_LEN: Cell<usize> = const { Cell::new(0) };
        static SCRIPT_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    struct ScriptMock;
    impl Backend for ScriptMock {
        unsafe fn open(_: &[CString; 6], _: u16, _: u32, out: *mut *mut QkpClient) -> c_int {
            *out = Box::into_raw(Box::new(0u8)).cast();
            0
        }
        unsafe fn command(_: *mut QkpClient, argv: &[*const c_char], lengths: &[usize],
                          reply: *mut *mut c_char, len: *mut usize) -> c_int {
            SCRIPT_CALLS.with(|c| c.set(c.get() + 1));
            let actual: Vec<Vec<u8>> = argv.iter().zip(lengths.iter()).map(|(&ptr, &n)| {
                std::slice::from_raw_parts(ptr.cast::<u8>(), n).to_vec()
            }).collect();
            let (expected, bytes) = SCRIPT_QUEUE.with(|q| {
                q.borrow_mut().pop_front().expect("unexpected backend command")
            });
            assert_eq!(actual, expected);
            *len = bytes.len();
            SCRIPT_LAST_LEN.with(|l| l.set(bytes.len()));
            *reply = Box::into_raw(bytes.into_boxed_slice()).cast::<u8>().cast();
            0
        }
        unsafe fn close(client: *mut QkpClient) {
            drop(Box::from_raw(client.cast::<u8>()));
        }
        unsafe fn free(reply: *mut c_char) {
            let len = SCRIPT_LAST_LEN.with(Cell::get);
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(reply.cast::<u8>(), len)));
        }
    }

    fn connect_script(steps: Vec<(Vec<&[u8]>, &[u8])>) -> Session<ScriptMock> {
        SCRIPT_CALLS.with(|c| c.set(0));
        SCRIPT_QUEUE.with(|q| {
            let mut q = q.borrow_mut();
            q.clear();
            q.push_back((
                vec![b"AUTH".to_vec(), b"low".to_vec(), b"pw".to_vec()],
                b"+OK\r\n".to_vec(),
            ));
            for (args, resp) in steps {
                q.push_back((args.into_iter().map(<[u8]>::to_vec).collect(), resp.to_vec()));
            }
        });
        Session::<ScriptMock>::connect(
            config(),
            AdminCredentials { user: "low", password: b"pw" },
        ).unwrap()
    }

    #[test]
    fn invalid_input_rejected_before_backend_command() {
        let mut session = connect_script(vec![]);
        assert_eq!(SCRIPT_CALLS.with(Cell::get), 1);
        assert_eq!(set_px_with(&mut session, b"k", b"v", 0), Err(AdminError::InvalidInput));
        assert_eq!(delete_with(&mut session, &[]), Err(AdminError::InvalidInput));
        assert_eq!(exists_with(&mut session, &[]), Err(AdminError::InvalidInput));
        assert_eq!(scan_with(&mut session, 0, Some(b"*"), Some(0)), Err(AdminError::InvalidInput));
        assert_eq!(SCRIPT_CALLS.with(Cell::get), 1);
    }

    #[test]
    fn convenience_commands_route_binary_safe_args_and_decode_replies() {
        let mut session = connect_script(vec![
            (vec![b"PING"], b"+PONG\r\n"),
            (vec![b"SET", b"k\0", b"v\xff"], b"+OK\r\n"),
            (vec![b"SET", b"k", b"v", b"PX", b"250"], b"+OK\r\n"),
            (vec![b"DEL", b"a", b"b"], b":2\r\n"),
            (vec![b"EXISTS", b"a", b"b"], b":1\r\n"),
            (vec![b"PTTL", b"k"], b":-2\r\n"),
            (vec![b"TTL", b"k"], b":-1\r\n"),
            (vec![b"DBSIZE"], b":42\r\n"),
            (vec![b"KEYS", b"p*"], b"*2\r\n$1\r\na\r\n$2\r\n\0b\r\n"),
            (vec![b"SCAN", b"7", b"MATCH", b"a:*", b"COUNT", b"16"], b"*2\r\n$2\r\n12\r\n*1\r\n$3\r\na:1\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$1\r\n0\r\n*0\r\n"),
            (vec![b"HSET", b"h", b"f\0", b"v\xff"], b":1\r\n"),
            (vec![b"HGET", b"h", b"f\0"], b"$2\r\nv\xff\r\n"),
            (vec![b"HGET", b"h", b"missing"], b"$-1\r\n"),
            (vec![b"HGETALL", b"h"], b"*4\r\n$2\r\nf1\r\n$2\r\nv1\r\n$2\r\nf2\r\n$0\r\n\r\n"),
            (vec![b"HGETALL", b"empty"], b"*0\r\n"),
        ]);
        assert_eq!(ping_with(&mut session), Ok(b"PONG".to_vec()));
        assert_eq!(set_with(&mut session, b"k\0", b"v\xff"), Ok(()));
        assert_eq!(set_px_with(&mut session, b"k", b"v", 250), Ok(()));
        assert_eq!(delete_with(&mut session, &[b"a", b"b"]), Ok(2));
        assert_eq!(exists_with(&mut session, &[b"a", b"b"]), Ok(1));
        assert_eq!(pttl_with(&mut session, b"k"), Ok(-2));
        assert_eq!(ttl_with(&mut session, b"k"), Ok(-1));
        assert_eq!(dbsize_with(&mut session), Ok(42));
        assert_eq!(keys_with(&mut session, b"p*"), Ok(vec![b"a".to_vec(), b"\0b".to_vec()]));
        assert_eq!(scan_with(&mut session, 7, Some(b"a:*"), Some(16)), Ok((12, vec![b"a:1".to_vec()])));
        assert_eq!(scan_with(&mut session, 0, None, None), Ok((0, vec![])));
        assert_eq!(hset_with(&mut session, b"h", b"f\0", b"v\xff"), Ok(1));
        assert_eq!(hget_with(&mut session, b"h", b"f\0"), Ok(Some(b"v\xff".to_vec())));
        assert_eq!(hget_with(&mut session, b"h", b"missing"), Ok(None));
        assert_eq!(hgetall_with(&mut session, b"h"), Ok(vec![
            (b"f1".to_vec(), b"v1".to_vec()),
            (b"f2".to_vec(), b"".to_vec()),
        ]));
        assert_eq!(hgetall_with(&mut session, b"empty"), Ok(vec![]));
        assert!(SCRIPT_QUEUE.with(|q| q.borrow().is_empty()));
    }

    #[test]
    fn strict_reply_decoding_rejects_malformed_shapes() {
        let mut session = connect_script(vec![
            (vec![b"SET", b"k", b"v"], b"+NO\r\n"),
            (vec![b"SET", b"k", b"v", b"PX", b"5"], b":1\r\n"),
            (vec![b"HGETALL", b"h"], b"*3\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n"),
            (vec![b"HGETALL", b"h"], b"*2\r\n$1\r\na\r\n:1\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$3\r\nabc\r\n*0\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$2\r\n+1\r\n*0\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$2\r\n-1\r\n*0\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$0\r\n\r\n*0\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$20\r\n18446744073709551616\r\n*0\r\n"),
            (vec![b"SCAN", b"0"], b"*1\r\n$1\r\n0\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$1\r\n0\r\n*1\r\n:1\r\n"),
        ]);
        assert_eq!(set_with(&mut session, b"k", b"v"), Err(AdminError::Protocol));
        assert_eq!(set_px_with(&mut session, b"k", b"v", 5), Err(AdminError::Protocol));
        assert_eq!(hgetall_with(&mut session, b"h"), Err(AdminError::Protocol));
        assert_eq!(hgetall_with(&mut session, b"h"), Err(AdminError::Protocol));
        for _ in 0..7 {
            assert_eq!(scan_with(&mut session, 0, None, None), Err(AdminError::Protocol));
        }
        assert_eq!(expect_bytes(AdminValue::Integer(1)), Err(AdminError::Protocol));
        assert_eq!(expect_integer(AdminValue::Bytes(b"1".to_vec())), Err(AdminError::Protocol));
        assert_eq!(expect_bytes_array(AdminValue::Null), Err(AdminError::Protocol));
        assert_eq!(expect_bytes_array(AdminValue::Array(vec![AdminValue::Integer(1)])), Err(AdminError::Protocol));
        assert_eq!(expect_pairs(AdminValue::Null), Err(AdminError::Protocol));
    }

    #[test]
    fn convenience_methods_sanitize_denied_errors_without_server_text() {
        let mut session = connect_script(vec![
            (vec![b"SET", b"k", b"v"], b"-ERR secret access denied\r\n"),
            (vec![b"DEL", b"k"], b"-ERR protected record\r\n"),
            (vec![b"SCAN", b"0"], b"*2\r\n$6\r\nsecret\r\n-ERR protected nested\r\n"),
            (vec![b"HGETALL", b"h"], b"*2\r\n$6\r\nsecret\r\n-ERR protected hash\r\n"),
            (vec![b"PING"], b"+PONG\r\n"),
        ]);
        for err in [
            set_with(&mut session, b"k", b"v").unwrap_err(),
            delete_with(&mut session, &[b"k"]).unwrap_err(),
            scan_with(&mut session, 0, None, None).unwrap_err(),
            hgetall_with(&mut session, b"h").unwrap_err(),
        ] {
            assert_eq!(err, AdminError::Denied);
            let rendered = format!("{err:?}");
            assert!(!rendered.contains("secret") && !rendered.contains("protected"));
        }
        // Denied replies must not invalidate the pinned authenticated session.
        assert_eq!(ping_with(&mut session), Ok(b"PONG".to_vec()));
    }
}
