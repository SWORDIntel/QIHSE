//! MongoDB OP_MSG + BSON wire client (authenticated, loopback-gated).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const OP_MSG: i32 = 2013;
const MAX_BSON_SIZE: usize = 16 * 1024 * 1024;
const MAX_OP_MSG_SIZE: usize = 16 * 1024 * 1024;
const MAX_BSON_DEPTH: usize = 64;
const MAX_BSON_ELEMENTS: usize = 65_536;

static OID_COUNTER: AtomicU32 = AtomicU32::new(1);

/// BSON document (key-value map).
pub type Document = HashMap<String, BsonValue>;

/// BSON value types.
#[derive(Debug, Clone, PartialEq)]
pub enum BsonValue {
    Int32(i32),
    Int64(i64),
    Double(f64),
    String(String),
    Boolean(bool),
    Null,
    ObjectId([u8; 12]),
    DateTime(i64),
    Document(Document),
    Array(Vec<BsonValue>),
    Binary(Vec<u8>),
}

impl BsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            BsonValue::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i32(&self) -> Option<i32> {
        match self {
            BsonValue::Int32(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            BsonValue::Int64(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            BsonValue::Boolean(v) => Some(*v),
            _ => None,
        }
    }
    pub fn as_document(&self) -> Option<&Document> {
        match self {
            BsonValue::Document(d) => Some(d),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&Vec<BsonValue>> {
        match self {
            BsonValue::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            BsonValue::Double(v) => Some(*v),
            _ => None,
        }
    }
}

/// MongoDB wire protocol error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MongoError {
    pub message: String,
    pub code: Option<i32>,
}

impl std::fmt::Display for MongoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MongoError: {}", self.message)
    }
}

impl std::error::Error for MongoError {}

impl MongoError {
    /// Stable error code for unavailable MongoDB protocol operations.
    pub const UNSUPPORTED_CODE: i32 = -1;

    fn unsupported() -> Self {
        Self {
            message: "MongoDB operations require an authenticated protocol adapter".to_string(),
            code: Some(Self::UNSUPPORTED_CODE),
        }
    }

    fn new(message: impl Into<String>, code: Option<i32>) -> Self {
        Self {
            message: message.into(),
            code,
        }
    }
}

/// Authenticated MongoDB connection configuration.
#[derive(Clone)]
pub struct MongoConfig {
    host: String,
    port: u16,
    username: String,
    password: String,
    auth_db: String,
    timeout: Duration,
    allow_plaintext_loopback: bool,
}

impl std::fmt::Debug for MongoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MongoConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("auth_db", &self.auth_db)
            .field("timeout", &self.timeout)
            .field("allow_plaintext_loopback", &self.allow_plaintext_loopback)
            .finish()
    }
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

fn validate_nonempty_no_nul(label: &str, value: &str) -> Result<(), MongoError> {
    if value.is_empty() {
        return Err(MongoError::new(format!("{label} must not be empty"), None));
    }
    if value.as_bytes().contains(&0) {
        return Err(MongoError::new(
            format!("{label} must not contain NUL bytes"),
            None,
        ));
    }
    Ok(())
}

impl MongoConfig {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            password: password.into(),
            auth_db: "admin".to_string(),
            timeout: Duration::from_secs(30),
            allow_plaintext_loopback: false,
        }
    }

    pub fn auth_db(mut self, db: impl Into<String>) -> Self {
        self.auth_db = db.into();
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn allow_plaintext_loopback(mut self) -> Self {
        self.allow_plaintext_loopback = true;
        self
    }

    pub fn connect(&self) -> Result<Client, MongoError> {
        if self.port == 0 {
            return Err(MongoError::new("port must be non-zero", None));
        }
        validate_nonempty_no_nul("host", &self.host)?;
        validate_nonempty_no_nul("username", &self.username)?;
        validate_nonempty_no_nul("password", &self.password)?;
        validate_nonempty_no_nul("auth_db", &self.auth_db)?;
        if self.timeout.is_zero() {
            return Err(MongoError::new("timeout must be non-zero", None));
        }

        if !self.allow_plaintext_loopback {
            return Err(MongoError::new(
                "plaintext MongoDB wire connection refused without explicit allow_plaintext_loopback opt-in",
                None,
            ));
        }
        if !is_loopback_host(&self.host) {
            return Err(MongoError::new(
                "plaintext MongoDB wire connection is restricted to loopback hosts",
                None,
            ));
        }

        let addrs = resolve_loopback_addrs(&self.host, self.port)?;
        let mut last_err: Option<std::io::Error> = None;
        let mut stream_opt: Option<TcpStream> = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = match stream_opt {
            Some(s) => s,
            None => {
                let detail = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no loopback address available".to_string());
                return Err(MongoError::new(
                    format!("failed to connect to loopback MongoDB server: {detail}"),
                    None,
                ));
            }
        };

        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| MongoError::new(format!("failed to set read timeout: {e}"), None))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| MongoError::new(format!("failed to set write timeout: {e}"), None))?;
        let _ = stream.set_nodelay(true);

        let mut conn = MongoConn {
            stream,
            next_request_id: 1,
        };

        let reply = {
            let auth_val = BsonValue::Int32(1);
            let user_val = BsonValue::String(self.username.clone());
            let pwd_val = BsonValue::String(self.password.clone());
            let db_val = BsonValue::String(self.auth_db.clone());
            let command = encode_ordered_document(&[
                ("authenticate", &auth_val),
                ("user", &user_val),
                ("pwd", &pwd_val),
                ("$db", &db_val),
            ])?;
            conn.round_trip(encode_op_msg(0, &command)?)?
        };
        check_reply_ok(&reply)?;
        Ok(Client {
            _host: self.host.clone(),
            _port: self.port,
            conn: Some(Arc::new(Mutex::new(Some(conn)))),
        })
    }
}

fn resolve_loopback_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, MongoError> {
    if host == "127.0.0.1" {
        return Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        )]);
    }
    if host == "::1" {
        return Ok(vec![SocketAddr::new(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            port,
        )]);
    }
    if host.eq_ignore_ascii_case("localhost") {
        let resolved = (host, port)
            .to_socket_addrs()
            .map_err(|e| MongoError::new(format!("failed to resolve localhost: {e}"), None))?;
        let mut out = Vec::new();
        for addr in resolved {
            if addr.ip().is_loopback() {
                out.push(addr);
            }
        }
        if out.is_empty() {
            return Err(MongoError::new(
                "localhost did not resolve to a loopback address",
                None,
            ));
        }
        return Ok(out);
    }
    Err(MongoError::new(
        "plaintext MongoDB wire connection is restricted to loopback hosts",
        None,
    ))
}

struct MongoConn {
    stream: TcpStream,
    next_request_id: i32,
}

impl MongoConn {
    fn next_id(&mut self) -> i32 {
        let id = self.next_request_id;
        self.next_request_id = if id == i32::MAX { 1 } else { id + 1 };
        id
    }

    fn round_trip(&mut self, mut frame: Vec<u8>) -> Result<Document, MongoError> {
        let req_id = self.next_id();
        frame[4..8].copy_from_slice(&req_id.to_le_bytes());
        self.stream
            .write_all(&frame)
            .map_err(|_| MongoError::new("MongoDB socket write failed", None))?;

        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|_| MongoError::new("MongoDB socket read failed", None))?;
        let msg_len = i32::from_le_bytes(len_buf);
        if msg_len < 26 || (msg_len as usize) > MAX_OP_MSG_SIZE {
            return Err(MongoError::new(
                "invalid OP_MSG reply length",
                None,
            ));
        }
        let total = msg_len as usize;
        let mut reply_buf = vec![0u8; total];
        reply_buf[..4].copy_from_slice(&len_buf);
        self.stream
            .read_exact(&mut reply_buf[4..])
            .map_err(|_| MongoError::new("MongoDB socket read failed", None))?;

        decode_op_msg(&reply_buf, req_id)
    }
}

fn value_as_i32_exact(val: &BsonValue) -> Option<i32> {
    match val {
        BsonValue::Int32(v) => Some(*v),
        BsonValue::Int64(v) => i32::try_from(*v).ok(),
        BsonValue::Double(v) if v.is_finite() && v.fract() == 0.0 => {
            if *v >= i32::MIN as f64 && *v <= i32::MAX as f64 {
                Some(*v as i32)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn value_as_u64_count(val: &BsonValue) -> Option<u64> {
    match val {
        BsonValue::Int32(v) if *v >= 0 => Some(*v as u64),
        BsonValue::Int64(v) if *v >= 0 => Some(*v as u64),
        BsonValue::Double(v) if v.is_finite() && *v >= 0.0 && v.fract() == 0.0 => {
            if *v < 18_446_744_073_709_551_616.0 {
                Some(*v as u64)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn reply_ok(reply: &Document) -> Result<bool, MongoError> {
    if reply.get("code").map_or(false, |code| value_as_i32_exact(code).is_none()) {
        return Err(MongoError::new("MongoDB reply has invalid error code", None));
    }
    match reply.get("ok").and_then(value_as_i32_exact) {
        Some(1) => Ok(true),
        Some(0) => Ok(false),
        _ => Err(MongoError::new("MongoDB reply missing valid ok field", None)),
    }
}

fn command_error(reply: &Document) -> MongoError {
    MongoError::new(
        "MongoDB command failed",
        reply.get("code").and_then(value_as_i32_exact),
    )
}

fn check_reply_ok(reply: &Document) -> Result<(), MongoError> {
    if reply_ok(reply)? {
        Ok(())
    } else {
        Err(command_error(reply))
    }
}

fn required_count(reply: &Document, key: &str) -> Result<u64, MongoError> {
    reply.get(key).and_then(value_as_u64_count)
        .ok_or_else(|| MongoError::new("MongoDB reply missing valid count", None))
}

fn write_error(reply: &Document) -> Result<Option<MongoError>, MongoError> {
    let mut error = None;
    if let Some(value) = reply.get("writeErrors") {
        let entries = value.as_array()
            .ok_or_else(|| MongoError::new("invalid MongoDB writeErrors", None))?;
        for entry in entries {
            let code = entry.as_document().and_then(|doc| doc.get("code"))
                .and_then(value_as_i32_exact)
                .ok_or_else(|| MongoError::new("invalid MongoDB write error", None))?;
            error = Some(MongoError::new("MongoDB write failed", Some(code)));
        }
    }
    if let Some(value) = reply.get("writeConcernError") {
        let code = value.as_document().and_then(|doc| doc.get("code"))
            .and_then(value_as_i32_exact)
            .ok_or_else(|| MongoError::new("invalid MongoDB write concern error", None))?;
        error = Some(MongoError::new("MongoDB write concern failed", Some(code)));
    }
    Ok(error)
}

fn validate_command_reply(fields: &[(&str, &BsonValue)], reply: &Document) -> Result<(), MongoError> {
    let invalid = || MongoError::new("invalid MongoDB command result", None);
    let field = |key: &str| fields.iter().find(|(name, _)| *name == key).map(|(_, v)| *v);
    match fields.first().map(|(name, _)| *name) {
        Some("insert") => {
            let expected = field("documents").and_then(BsonValue::as_array)
                .ok_or_else(invalid)?.len() as u64;
            if required_count(reply, "n")? != expected {
                return Err(invalid());
            }
        }
        Some("count") => { required_count(reply, "n")?; }
        Some("delete") => {
            let n = required_count(reply, "n")?;
            if field("deletes").and_then(BsonValue::as_array).map_or(false, |specs| {
                specs.len() == 1 && specs[0].as_document()
                    .and_then(|spec| spec.get("limit")).and_then(value_as_u64_count) == Some(1)
            }) && n > 1 {
                return Err(invalid());
            }
        }
        Some("update") => {
            let matched = required_count(reply, "n")?;
            let modified = required_count(reply, "nModified")?;
            if modified > matched || (field("updates").and_then(BsonValue::as_array)
                .map_or(false, |specs| specs.len() == 1 && specs[0].as_document()
                    .and_then(|spec| spec.get("multi")).and_then(BsonValue::as_bool) == Some(false))
                && matched > 1) {
                return Err(invalid());
            }
        }
        Some("find") | Some("listCollections") => {
            let batch = extract_first_batch(reply)?;
            let db = field("$db").and_then(BsonValue::as_str).ok_or_else(invalid)?;
            let ns = reply.get("cursor").and_then(BsonValue::as_document)
                .and_then(|cursor| cursor.get("ns")).and_then(BsonValue::as_str)
                .ok_or_else(invalid)?;
            if fields[0].0 == "find" {
                let collection = fields[0].1.as_str().ok_or_else(invalid)?;
                if ns != format!("{db}.{collection}") ||
                    (field("limit").and_then(value_as_u64_count) == Some(1) && batch.len() > 1) {
                    return Err(invalid());
                }
            } else {
                // QIHSE uses the database name; MongoDB uses the command namespace.
                if ns != db && ns != format!("{db}.$cmd.listCollections") {
                    return Err(invalid());
                }
                if batch.iter().any(|doc| !doc.get("name").and_then(BsonValue::as_str)
                    .map_or(false, |name| !name.is_empty())) {
                    return Err(invalid());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn generate_object_id() -> [u8; 12] {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = OID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut oid = [0u8; 12];
    oid[0..4].copy_from_slice(&secs.to_be_bytes());
    oid[4..8].copy_from_slice(&(pid ^ nanos.rotate_left(13)).to_be_bytes());
    let seq_bytes = seq.to_be_bytes();
    oid[8] = (nanos & 0xff) as u8;
    oid[9..12].copy_from_slice(&seq_bytes[1..4]);
    oid
}

fn encode_op_msg(request_id: i32, cmd_bson: &[u8]) -> Result<Vec<u8>, MongoError> {
    if cmd_bson.len() > MAX_BSON_SIZE {
        return Err(MongoError::new(
            "BSON command document exceeds 16 MiB limit",
            None,
        ));
    }
    let total_len = 16usize
        .checked_add(5)
        .and_then(|n| n.checked_add(cmd_bson.len()))
        .ok_or_else(|| MongoError::new("OP_MSG length overflow", None))?;
    if total_len > MAX_OP_MSG_SIZE {
        return Err(MongoError::new("OP_MSG frame exceeds 16 MiB limit", None));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(total_len as i32).to_le_bytes());
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // responseTo
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flagBits
    out.push(0u8); // section kind 0
    out.extend_from_slice(cmd_bson);
    Ok(out)
}

fn decode_op_msg(frame: &[u8], expected_response_to: i32) -> Result<Document, MongoError> {
    if frame.len() < 26 || frame.len() > MAX_OP_MSG_SIZE {
        return Err(MongoError::new("invalid OP_MSG frame size", None));
    }
    let msg_len = i32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
    if msg_len < 26 || (msg_len as usize) != frame.len() {
        return Err(MongoError::new("OP_MSG declared length mismatch", None));
    }
    let response_to = i32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);
    if response_to != expected_response_to {
        return Err(MongoError::new("OP_MSG responseTo mismatch", None));
    }
    let opcode = i32::from_le_bytes([frame[12], frame[13], frame[14], frame[15]]);
    if opcode != OP_MSG {
        return Err(MongoError::new(
            "unexpected OP_MSG opcode",
            None,
        ));
    }
    let flags = u32::from_le_bytes([frame[16], frame[17], frame[18], frame[19]]);
    if (flags & 0x0000_FFFF) != 0 {
        return Err(MongoError::new("unsupported OP_MSG flags", None));
    }
    if frame[20] != 0 {
        return Err(MongoError::new(
            "unsupported OP_MSG section kind",
            None,
        ));
    }
    let mut elem_count = 0usize;
    decode_bson_document(&frame[21..], 0, &mut elem_count)
}

fn check_cstr_key(key: &str) -> Result<(), MongoError> {
    if key.as_bytes().contains(&0) {
        return Err(MongoError::new("BSON key contains interior NUL byte", None));
    }
    Ok(())
}

fn encode_ordered_document(fields: &[(&str, &BsonValue)]) -> Result<Vec<u8>, MongoError> {
    let mut elem_count = 0usize;
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&[0u8; 4]);
    for &(k, v) in fields {
        encode_element(&mut buf, k, v, 0, &mut elem_count)?;
    }
    buf.push(0x00);
    if buf.len() > MAX_BSON_SIZE {
        return Err(MongoError::new("BSON document exceeds 16 MiB limit", None));
    }
    let sz = (buf.len() as i32).to_le_bytes();
    buf[0..4].copy_from_slice(&sz);
    Ok(buf)
}

fn encode_user_document(
    doc: &Document,
    depth: usize,
    elem_count: &mut usize,
) -> Result<Vec<u8>, MongoError> {
    if depth > MAX_BSON_DEPTH {
        return Err(MongoError::new("BSON nesting depth exceeds 64", None));
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; 4]);
    if let Some(id_val) = doc.get("_id") {
        encode_element(&mut buf, "_id", id_val, depth, elem_count)?;
    }
    let mut keys: Vec<&str> = doc
        .keys()
        .map(|k| k.as_str())
        .filter(|k| *k != "_id")
        .collect();
    keys.sort_unstable();
    for k in keys {
        if let Some(v) = doc.get(k) {
            encode_element(&mut buf, k, v, depth, elem_count)?;
        }
    }
    buf.push(0x00);
    if buf.len() > MAX_BSON_SIZE {
        return Err(MongoError::new("BSON document exceeds 16 MiB limit", None));
    }
    let sz = (buf.len() as i32).to_le_bytes();
    buf[0..4].copy_from_slice(&sz);
    Ok(buf)
}

fn encode_array(
    arr: &[BsonValue],
    depth: usize,
    elem_count: &mut usize,
) -> Result<Vec<u8>, MongoError> {
    if depth > MAX_BSON_DEPTH {
        return Err(MongoError::new("BSON nesting depth exceeds 64", None));
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0u8; 4]);
    for (idx, v) in arr.iter().enumerate() {
        let key = idx.to_string();
        encode_element(&mut buf, &key, v, depth, elem_count)?;
    }
    buf.push(0x00);
    if buf.len() > MAX_BSON_SIZE {
        return Err(MongoError::new("BSON array exceeds 16 MiB limit", None));
    }
    let sz = (buf.len() as i32).to_le_bytes();
    buf[0..4].copy_from_slice(&sz);
    Ok(buf)
}

fn encode_element(
    buf: &mut Vec<u8>,
    key: &str,
    val: &BsonValue,
    depth: usize,
    elem_count: &mut usize,
) -> Result<(), MongoError> {
    if depth > MAX_BSON_DEPTH {
        return Err(MongoError::new("BSON nesting depth exceeds 64", None));
    }
    *elem_count += 1;
    if *elem_count > MAX_BSON_ELEMENTS {
        return Err(MongoError::new(
            "BSON element count exceeds 65536 limit",
            None,
        ));
    }
    check_cstr_key(key)?;
    match val {
        BsonValue::Double(v) => {
            buf.push(0x01);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        BsonValue::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(MongoError::new(
                    "BSON string contains interior NUL byte",
                    None,
                ));
            }
            let slen = s
                .len()
                .checked_add(1)
                .ok_or_else(|| MongoError::new("BSON string length overflow", None))?;
            if slen > MAX_BSON_SIZE {
                return Err(MongoError::new("BSON string exceeds 16 MiB limit", None));
            }
            buf.push(0x02);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&(slen as i32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
            buf.push(0x00);
        }
        BsonValue::Document(d) => {
            let sub = encode_user_document(d, depth + 1, elem_count)?;
            buf.push(0x03);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&sub);
        }
        BsonValue::Array(a) => {
            let sub = encode_array(a, depth + 1, elem_count)?;
            buf.push(0x04);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&sub);
        }
        BsonValue::Binary(b) => {
            if b.len() > MAX_BSON_SIZE {
                return Err(MongoError::new("BSON binary exceeds 16 MiB limit", None));
            }
            buf.push(0x05);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&(b.len() as i32).to_le_bytes());
            buf.push(0x00); // subtype 0 (generic binary)
            buf.extend_from_slice(b);
        }
        BsonValue::ObjectId(oid) => {
            buf.push(0x07);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(oid);
        }
        BsonValue::Boolean(b) => {
            buf.push(0x08);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.push(if *b { 0x01 } else { 0x00 });
        }
        BsonValue::DateTime(ms) => {
            buf.push(0x09);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&ms.to_le_bytes());
        }
        BsonValue::Null => {
            buf.push(0x0A);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
        }
        BsonValue::Int32(i) => {
            buf.push(0x10);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&i.to_le_bytes());
        }
        BsonValue::Int64(i) => {
            buf.push(0x12);
            buf.extend_from_slice(key.as_bytes());
            buf.push(0x00);
            buf.extend_from_slice(&i.to_le_bytes());
        }
    }
    if buf.len() > MAX_BSON_SIZE {
        return Err(MongoError::new("BSON document exceeds 16 MiB limit", None));
    }
    Ok(())
}

fn decode_bson_document(
    bytes: &[u8],
    depth: usize,
    elem_count: &mut usize,
) -> Result<Document, MongoError> {
    let pairs = decode_bson_pairs(bytes, depth, elem_count)?;
    let mut doc = Document::with_capacity(pairs.len());
    for (k, v) in pairs {
        if doc.insert(k, v).is_some() {
            return Err(MongoError::new("duplicate BSON field", None));
        }
    }
    Ok(doc)
}

fn decode_bson_array(
    bytes: &[u8],
    depth: usize,
    elem_count: &mut usize,
) -> Result<Vec<BsonValue>, MongoError> {
    let pairs = decode_bson_pairs(bytes, depth, elem_count)?;
    for (index, (key, _)) in pairs.iter().enumerate() {
        if *key != index.to_string() {
            return Err(MongoError::new("invalid BSON array index", None));
        }
    }
    Ok(pairs.into_iter().map(|(_, v)| v).collect())
}

fn decode_bson_pairs(
    bytes: &[u8],
    depth: usize,
    elem_count: &mut usize,
) -> Result<Vec<(String, BsonValue)>, MongoError> {
    if depth > MAX_BSON_DEPTH {
        return Err(MongoError::new("BSON nesting depth exceeds 64", None));
    }
    if bytes.len() < 5 || bytes.len() > MAX_BSON_SIZE {
        return Err(MongoError::new("invalid BSON document size", None));
    }
    let declared = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if declared < 5 || (declared as usize) != bytes.len() {
        return Err(MongoError::new(
            "BSON declared length does not match buffer",
            None,
        ));
    }
    let end = bytes.len() - 1;
    if bytes[end] != 0x00 {
        return Err(MongoError::new("BSON document missing trailing 0x00", None));
    }

    let mut out = Vec::new();
    let mut pos = 4usize;
    while pos < end {
        let tag = bytes[pos];
        pos += 1;
        if tag == 0x00 {
            return Err(MongoError::new("unexpected early BSON terminator", None));
        }
        *elem_count += 1;
        if *elem_count > MAX_BSON_ELEMENTS {
            return Err(MongoError::new(
                "BSON element count exceeds 65536 limit",
                None,
            ));
        }
        let nul_rel = bytes[pos..end]
            .iter()
            .position(|&b| b == 0x00)
            .ok_or_else(|| MongoError::new("unterminated BSON key", None))?;
        let key_bytes = &bytes[pos..pos + nul_rel];
        let key = std::str::from_utf8(key_bytes)
            .map_err(|_| MongoError::new("invalid UTF-8 in BSON key", None))?
            .to_string();
        pos += nul_rel + 1;

        let val = match tag {
            0x01 => {
                if end - pos < 8 {
                    return Err(MongoError::new("truncated BSON double", None));
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&bytes[pos..pos + 8]);
                pos += 8;
                BsonValue::Double(f64::from_le_bytes(raw))
            }
            0x02 => {
                if end - pos < 4 {
                    return Err(MongoError::new("truncated BSON string length", None));
                }
                let slen = i32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                pos += 4;
                if slen < 1 || (slen as usize) > end - pos {
                    return Err(MongoError::new("invalid BSON string length", None));
                }
                let slen = slen as usize;
                if bytes[pos + slen - 1] != 0x00 {
                    return Err(MongoError::new("BSON string missing trailing NUL", None));
                }
                let str_bytes = &bytes[pos..pos + slen - 1];
                if str_bytes.contains(&0) {
                    return Err(MongoError::new(
                        "BSON string contains interior NUL byte",
                        None,
                    ));
                }
                let s = std::str::from_utf8(str_bytes)
                    .map_err(|_| MongoError::new("invalid UTF-8 in BSON string", None))?
                    .to_string();
                pos += slen;
                BsonValue::String(s)
            }
            0x03 => {
                if end - pos < 5 {
                    return Err(MongoError::new("truncated BSON subdocument", None));
                }
                let dlen = i32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                if dlen < 5 || (dlen as usize) > end - pos {
                    return Err(MongoError::new("invalid BSON subdocument length", None));
                }
                let dlen = dlen as usize;
                let doc = decode_bson_document(&bytes[pos..pos + dlen], depth + 1, elem_count)?;
                pos += dlen;
                BsonValue::Document(doc)
            }
            0x04 => {
                if end - pos < 5 {
                    return Err(MongoError::new("truncated BSON array", None));
                }
                let alen = i32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                if alen < 5 || (alen as usize) > end - pos {
                    return Err(MongoError::new("invalid BSON array length", None));
                }
                let alen = alen as usize;
                let arr = decode_bson_array(&bytes[pos..pos + alen], depth + 1, elem_count)?;
                pos += alen;
                BsonValue::Array(arr)
            }
            0x05 => {
                if end - pos < 5 {
                    return Err(MongoError::new("truncated BSON binary header", None));
                }
                let blen = i32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                let subtype = bytes[pos + 4];
                pos += 5;
                if blen < 0 || (blen as usize) > end - pos {
                    return Err(MongoError::new("invalid BSON binary length", None));
                }
                if subtype != 0 {
                    return Err(MongoError::new(
                        "unsupported BSON binary subtype",
                        None,
                    ));
                }
                let blen = blen as usize;
                let data = bytes[pos..pos + blen].to_vec();
                pos += blen;
                BsonValue::Binary(data)
            }
            0x07 => {
                if end - pos < 12 {
                    return Err(MongoError::new("truncated BSON ObjectId", None));
                }
                let mut oid = [0u8; 12];
                oid.copy_from_slice(&bytes[pos..pos + 12]);
                pos += 12;
                BsonValue::ObjectId(oid)
            }
            0x08 => {
                if end - pos < 1 {
                    return Err(MongoError::new("truncated BSON boolean", None));
                }
                let b = match bytes[pos] {
                    0x00 => false,
                    0x01 => true,
                    _ => {
                        return Err(MongoError::new(
                            "invalid BSON boolean byte",
                            None,
                        ))
                    }
                };
                pos += 1;
                BsonValue::Boolean(b)
            }
            0x09 => {
                if end - pos < 8 {
                    return Err(MongoError::new("truncated BSON DateTime", None));
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&bytes[pos..pos + 8]);
                pos += 8;
                BsonValue::DateTime(i64::from_le_bytes(raw))
            }
            0x0A => BsonValue::Null,
            0x10 => {
                if end - pos < 4 {
                    return Err(MongoError::new("truncated BSON Int32", None));
                }
                let mut raw = [0u8; 4];
                raw.copy_from_slice(&bytes[pos..pos + 4]);
                pos += 4;
                BsonValue::Int32(i32::from_le_bytes(raw))
            }
            0x12 => {
                if end - pos < 8 {
                    return Err(MongoError::new("truncated BSON Int64", None));
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&bytes[pos..pos + 8]);
                pos += 8;
                BsonValue::Int64(i64::from_le_bytes(raw))
            }
            _ => {
                return Err(MongoError::new(
                    "unsupported BSON element type",
                    None,
                ))
            }
        };
        out.push((key, val));
    }
    if pos != end {
        return Err(MongoError::new("BSON element overrun", None));
    }
    Ok(out)
}

/// Insert result.
#[derive(Debug, Clone, PartialEq)]
pub struct InsertOneResult {
    pub inserted_id: BsonValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InsertManyResult {
    pub inserted_ids: Vec<BsonValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateResult {
    pub matched_count: u64,
    pub modified_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteResult {
    pub deleted_count: u64,
}

/// Collection handle.
pub struct Collection {
    name: String,
    db_name: String,
    _client: std::sync::Arc<Client>,
}

impl Collection {
    pub fn name(&self) -> &str {
        &self.name
    }

    fn run_command(&self, fields: &[(&str, &BsonValue)]) -> Result<Document, MongoError> {
        self._client.exec_ordered(fields)
    }

    pub fn drop(&self) -> Result<(), MongoError> {
        let cmd_val = BsonValue::String(self.name.clone());
        let db_val = BsonValue::String(self.db_name.clone());
        self.run_command(&[("drop", &cmd_val), ("$db", &db_val)])?;
        Ok(())
    }

    pub fn insert_one(&self, mut doc: Document) -> Result<InsertOneResult, MongoError> {
        if self._client.conn.is_none() {
            return Err(MongoError::unsupported());
        }
        if !doc.contains_key("_id") {
            doc.insert("_id".to_string(), BsonValue::ObjectId(generate_object_id()));
        }
        let inserted_id = doc.get("_id").cloned().unwrap_or(BsonValue::Null);
        let cmd_val = BsonValue::String(self.name.clone());
        let docs_val = BsonValue::Array(vec![BsonValue::Document(doc)]);
        let db_val = BsonValue::String(self.db_name.clone());
        self.run_command(&[
            ("insert", &cmd_val),
            ("documents", &docs_val),
            ("$db", &db_val),
        ])?;
        Ok(InsertOneResult { inserted_id })
    }

    pub fn insert_many(&self, mut docs: Vec<Document>) -> Result<InsertManyResult, MongoError> {
        if self._client.conn.is_none() {
            return Err(MongoError::unsupported());
        }
        if docs.is_empty() {
            return Err(MongoError::new(
                "insert_many requires at least one document",
                None,
            ));
        }
        let mut inserted_ids = Vec::with_capacity(docs.len());
        let mut arr = Vec::with_capacity(docs.len());
        for doc in &mut docs {
            if !doc.contains_key("_id") {
                doc.insert("_id".to_string(), BsonValue::ObjectId(generate_object_id()));
            }
            inserted_ids.push(doc.get("_id").cloned().unwrap_or(BsonValue::Null));
        }
        for doc in docs {
            arr.push(BsonValue::Document(doc));
        }
        let cmd_val = BsonValue::String(self.name.clone());
        let docs_val = BsonValue::Array(arr);
        let db_val = BsonValue::String(self.db_name.clone());
        self.run_command(&[
            ("insert", &cmd_val),
            ("documents", &docs_val),
            ("$db", &db_val),
        ])?;
        Ok(InsertManyResult { inserted_ids })
    }

    pub fn find_one(&self, filter: Document) -> Result<Option<Document>, MongoError> {
        let cmd_val = BsonValue::String(self.name.clone());
        let filter_val = BsonValue::Document(filter);
        let limit_val = BsonValue::Int32(1);
        let db_val = BsonValue::String(self.db_name.clone());
        let reply = self.run_command(&[
            ("find", &cmd_val),
            ("filter", &filter_val),
            ("limit", &limit_val),
            ("$db", &db_val),
        ])?;
        let mut docs = extract_first_batch(&reply)?;
        if docs.is_empty() {
            Ok(None)
        } else {
            Ok(Some(docs.swap_remove(0)))
        }
    }

    pub fn find(&self, filter: Document) -> Result<Cursor, MongoError> {
        let cmd_val = BsonValue::String(self.name.clone());
        let filter_val = BsonValue::Document(filter);
        let db_val = BsonValue::String(self.db_name.clone());
        let reply = self.run_command(&[
            ("find", &cmd_val),
            ("filter", &filter_val),
            ("$db", &db_val),
        ])?;
        let results = extract_first_batch(&reply)?;
        Ok(Cursor {
            results,
            position: 0,
        })
    }

    pub fn update_one(
        &self,
        filter: Document,
        update: Document,
    ) -> Result<UpdateResult, MongoError> {
        let mut spec = Document::new();
        spec.insert("q".to_string(), BsonValue::Document(filter));
        spec.insert("u".to_string(), BsonValue::Document(update));
        spec.insert("multi".to_string(), BsonValue::Boolean(false));

        let cmd_val = BsonValue::String(self.name.clone());
        let updates_val = BsonValue::Array(vec![BsonValue::Document(spec)]);
        let db_val = BsonValue::String(self.db_name.clone());
        let reply = self.run_command(&[
            ("update", &cmd_val),
            ("updates", &updates_val),
            ("$db", &db_val),
        ])?;
        let matched_count = required_count(&reply, "n")?;
        let modified_count = required_count(&reply, "nModified")?;
        Ok(UpdateResult {
            matched_count,
            modified_count,
        })
    }

    pub fn delete_one(&self, filter: Document) -> Result<DeleteResult, MongoError> {
        let mut spec = Document::new();
        spec.insert("q".to_string(), BsonValue::Document(filter));
        spec.insert("limit".to_string(), BsonValue::Int32(1));

        let cmd_val = BsonValue::String(self.name.clone());
        let deletes_val = BsonValue::Array(vec![BsonValue::Document(spec)]);
        let db_val = BsonValue::String(self.db_name.clone());
        let reply = self.run_command(&[
            ("delete", &cmd_val),
            ("deletes", &deletes_val),
            ("$db", &db_val),
        ])?;
        let deleted_count = required_count(&reply, "n")?;
        Ok(DeleteResult { deleted_count })
    }

    pub fn count_documents(&self, filter: Document) -> Result<u64, MongoError> {
        let cmd_val = BsonValue::String(self.name.clone());
        let query_val = BsonValue::Document(filter);
        let db_val = BsonValue::String(self.db_name.clone());
        let reply = self.run_command(&[
            ("count", &cmd_val),
            ("query", &query_val),
            ("$db", &db_val),
        ])?;
        required_count(&reply, "n")
    }
}

fn extract_first_batch(reply: &Document) -> Result<Vec<Document>, MongoError> {
    let cursor_doc = reply
        .get("cursor")
        .and_then(BsonValue::as_document)
        .ok_or_else(|| MongoError::new("reply missing cursor document", None))?;
    match cursor_doc.get("id") {
        Some(BsonValue::Int64(0)) | Some(BsonValue::Int32(0)) => {}
        Some(BsonValue::Int64(_)) | Some(BsonValue::Int32(_)) => {
            return Err(MongoError::new("MongoDB getMore is not supported", Some(MongoError::UNSUPPORTED_CODE)));
        }
        _ => return Err(MongoError::new("cursor missing valid id", None)),
    }
    if !cursor_doc.get("ns").and_then(BsonValue::as_str).map_or(false, |ns| !ns.is_empty()) {
        return Err(MongoError::new("cursor missing valid namespace", None));
    }
    let batch = cursor_doc
        .get("firstBatch")
        .and_then(BsonValue::as_array)
        .ok_or_else(|| MongoError::new("cursor missing firstBatch array", None))?;
    let mut docs = Vec::with_capacity(batch.len());
    for item in batch {
        match item {
            BsonValue::Document(d) => docs.push(d.clone()),
            _ => {
                return Err(MongoError::new(
                    "cursor firstBatch contains non-document entry",
                    None,
                ))
            }
        }
    }
    Ok(docs)
}

/// Query cursor.
pub struct Cursor {
    results: Vec<Document>,
    position: usize,
}

impl Iterator for Cursor {
    type Item = Document;
    fn next(&mut self) -> Option<Self::Item> {
        if self.position < self.results.len() {
            let doc = self.results[self.position].clone();
            self.position += 1;
            Some(doc)
        } else {
            None
        }
    }
}

/// Database handle.
pub struct Database {
    name: String,
    client: std::sync::Arc<Client>,
}

impl Database {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn collection(&self, name: &str) -> Collection {
        Collection {
            name: name.to_string(),
            db_name: self.name.clone(),
            _client: self.client.clone(),
        }
    }

    pub fn command(
        &self,
        cmd_name: &str,
        arg: BsonValue,
        extra: Vec<(&str, BsonValue)>,
    ) -> Result<Document, MongoError> {
        if self.client.conn.is_none() {
            return Err(MongoError::unsupported());
        }
        validate_nonempty_no_nul("command name", cmd_name)?;
        if cmd_name == "$db" {
            return Err(MongoError::new("command name must not be $db", None));
        }
        let db_val = BsonValue::String(self.name.clone());
        let mut fields: Vec<(&str, &BsonValue)> = Vec::with_capacity(extra.len() + 2);
        fields.push((cmd_name, &arg));
        let mut has_db = false;
        for (k, v) in &extra {
            if *k == "$db" {
                has_db = true;
            }
            fields.push((k, v));
        }
        if !has_db {
            fields.push(("$db", &db_val));
        }
        self.client.exec_ordered(&fields)
    }

    pub fn list_collection_names(&self) -> Result<Vec<String>, MongoError> {
        let cmd_val = BsonValue::Int32(1);
        let db_val = BsonValue::String(self.name.clone());
        let reply = self
            .client
            .exec_ordered(&[("listCollections", &cmd_val), ("$db", &db_val)])?;
        let batch = extract_first_batch(&reply)?;
        let mut names = Vec::with_capacity(batch.len());
        for doc in batch {
            let name = doc
                .get("name")
                .and_then(BsonValue::as_str)
                .ok_or_else(|| MongoError::new("listCollections entry missing name", None))?;
            names.push(name.to_string());
        }
        Ok(names)
    }
}

/// MongoDB client.
pub struct Client {
    _host: String,
    _port: u16,
    conn: Option<Arc<Mutex<Option<MongoConn>>>>,
}

impl Client {
    pub fn connect(_host: &str, _port: u16) -> Result<Self, MongoError> {
        Err(MongoError::unsupported())
    }

    pub fn connect_auth(config: &MongoConfig) -> Result<Self, MongoError> {
        config.connect()
    }

    pub fn database(&self, name: &str) -> Database {
        Database {
            name: name.to_string(),
            client: std::sync::Arc::new(Client {
                _host: self._host.clone(),
                _port: self._port,
                conn: self.conn.clone(),
            }),
        }
    }

    fn exec_ordered(&self, fields: &[(&str, &BsonValue)]) -> Result<Document, MongoError> {
        let conn = self.conn.as_ref().ok_or_else(MongoError::unsupported)?;
        // Encode before touching the stream: local input errors do not desynchronize it.
        let command = encode_ordered_document(fields)?;
        let frame = encode_op_msg(0, &command)?;
        let mut guard = conn
            .lock()
            .map_err(|_| MongoError::new("connection lock poisoned", None))?;
        let connection = guard.as_mut()
            .ok_or_else(|| MongoError::new("MongoDB connection invalidated", None))?;
        let result = connection.round_trip(frame).and_then(|reply| {
            let ok = reply_ok(&reply)?;
            if ok {
                if let Some(error) = write_error(&reply)? {
                    return Ok(Err(error));
                }
                validate_command_reply(fields, &reply)?;
                Ok(Ok(reply))
            } else {
                Ok(Err(command_error(&reply)))
            }
        });
        match result {
            Ok(reply) => reply,
            Err(error) => {
                // Never retry a potentially applied write or reuse a desynchronized stream.
                *guard = None;
                Err(error)
            }
        }
    }

    pub fn ping(&self) -> Result<bool, MongoError> {
        let ping_val = BsonValue::Int32(1);
        let db_val = BsonValue::String("admin".to_string());
        self.exec_ordered(&[("ping", &ping_val), ("$db", &db_val)])?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_collection_operations_fail_closed_without_payloads_or_fake_results() {
        let client = Client {
            _host: "invalid-host".into(),
            _port: 27017,
            conn: None,
        };
        let db = client.database("db");
        let collection = db.collection("records");
        assert_eq!(collection.name(), "records");
        let mut protected = Document::new();
        protected.insert("secret".into(), BsonValue::String("protected-payload".into()));
        let assert_unsupported = |error: MongoError| {
            assert_eq!(error.code, Some(MongoError::UNSUPPORTED_CODE));
            assert!(!error.to_string().contains("protected-payload"));
        };
        assert_unsupported(
            collection
                .insert_one(protected.clone())
                .err()
                .expect("insert one"),
        );
        assert_unsupported(
            collection
                .insert_many(vec![protected.clone()])
                .err()
                .expect("insert many"),
        );
        assert_unsupported(
            collection
                .find_one(protected.clone())
                .err()
                .expect("find one"),
        );
        assert_unsupported(collection.find(protected.clone()).err().expect("find"));
        assert_unsupported(
            collection
                .update_one(protected.clone(), protected.clone())
                .err()
                .expect("update"),
        );
        assert_unsupported(
            collection
                .delete_one(protected.clone())
                .err()
                .expect("delete"),
        );
        assert_unsupported(collection.count_documents(protected).err().expect("count"));
        assert_unsupported(collection.drop().err().expect("drop"));
        assert_unsupported(db.list_collection_names().err().expect("listCollections"));
        assert_unsupported(
            db.command("ping", BsonValue::Int32(1), vec![])
                .err()
                .expect("command"),
        );
        assert_unsupported(client.ping().err().expect("ping"));
    }

    #[test]
    fn config_rejects_plaintext_without_opt_in_and_non_loopback_before_connect() {
        let no_opt_in = MongoConfig::new("127.0.0.1", 27017, "user", "secret-pw");
        let err = no_opt_in.connect().err().expect("must require opt-in");
        assert!(!err.to_string().contains("secret-pw"));

        let remote = MongoConfig::new("192.0.2.1", 27017, "user", "secret-pw")
            .allow_plaintext_loopback();
        let err = remote.connect().err().expect("must reject non-loopback");
        assert!(!err.to_string().contains("secret-pw"));

        let zero_port = MongoConfig::new("127.0.0.1", 0, "user", "secret-pw")
            .allow_plaintext_loopback();
        assert!(zero_port.connect().is_err());

        let nul_user = MongoConfig::new("127.0.0.1", 27017, "bad\0user", "secret-pw")
            .allow_plaintext_loopback();
        assert!(nul_user.connect().is_err());

        let zero_timeout = MongoConfig::new("127.0.0.1", 27017, "user", "secret-pw")
            .timeout(Duration::ZERO)
            .allow_plaintext_loopback();
        assert!(zero_timeout.connect().is_err());
    }

    #[test]
    fn bson_round_trip_all_types_and_ordered_command_first_field() {
        let mut sub = Document::new();
        sub.insert("nested".into(), BsonValue::Boolean(true));
        let mut user_doc = Document::new();
        user_doc.insert("z_last".into(), BsonValue::Int64(9_000_000_001));
        user_doc.insert("_id".into(), BsonValue::ObjectId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]));
        user_doc.insert("dbl".into(), BsonValue::Double(3.5));
        user_doc.insert("i32".into(), BsonValue::Int32(-42));
        user_doc.insert("str".into(), BsonValue::String("hello".into()));
        user_doc.insert("null".into(), BsonValue::Null);
        user_doc.insert("dt".into(), BsonValue::DateTime(1_700_000_000_000));
        user_doc.insert("bin".into(), BsonValue::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]));
        user_doc.insert("sub".into(), BsonValue::Document(sub));
        user_doc.insert(
            "arr".into(),
            BsonValue::Array(vec![BsonValue::Int32(1), BsonValue::String("two".into())]),
        );

        let cmd_val = BsonValue::String("vault".into());
        let doc_val = BsonValue::Document(user_doc.clone());
        let db_val = BsonValue::String("db".into());
        let encoded = encode_ordered_document(&[
            ("find", &cmd_val),
            ("filter", &doc_val),
            ("$db", &db_val),
        ])
        .expect("encode ordered cmd");

        // Verify first field on the wire is strictly "find"
        assert_eq!(encoded[4], 0x02);
        assert_eq!(&encoded[5..10], b"find\0");

        let mut frame = encode_op_msg(7, &encoded).expect("encode OP_MSG");
        // Simulate server reply header where responseTo echoes request_id (7).
        frame[8..12].copy_from_slice(&7i32.to_le_bytes());
        let decoded = decode_op_msg(&frame, 7).expect("decode OP_MSG");
        assert_eq!(decoded.get("find"), Some(&cmd_val));
        assert_eq!(decoded.get("$db"), Some(&db_val));
        assert_eq!(decoded.get("filter"), Some(&doc_val));
    }

    #[test]
    fn bson_and_op_msg_reject_malformed_inputs_without_panicking() {
        // Interior NUL in string/key
        let bad_str = BsonValue::String("abc\0def".into());
        assert!(encode_ordered_document(&[("k", &bad_str)]).is_err());
        let ok_val = BsonValue::Int32(1);
        assert!(encode_ordered_document(&[("bad\0key", &ok_val)]).is_err());

        // Missing trailing 0x00
        let mut bad_doc = vec![5, 0, 0, 0, 0x01];
        let mut elems = 0;
        assert!(decode_bson_document(&bad_doc, 0, &mut elems).is_err());

        // Length mismatch
        bad_doc[4] = 0x00;
        bad_doc.push(0x00);
        assert!(decode_bson_document(&bad_doc, 0, &mut elems).is_err());

        // Depth > 64
        let mut deep = BsonValue::Int32(1);
        for _ in 0..66 {
            let mut d = Document::new();
            d.insert("x".into(), deep);
            deep = BsonValue::Document(d);
        }
        assert!(encode_ordered_document(&[("deep", &deep)]).is_err());

        // Element count > 65536
        let too_many = BsonValue::Array(vec![BsonValue::Null; MAX_BSON_ELEMENTS + 1]);
        assert!(encode_ordered_document(&[("arr", &too_many)]).is_err());

        // Size > 16 MiB
        let too_big = BsonValue::Binary(vec![0u8; MAX_BSON_SIZE + 1]);
        assert!(encode_ordered_document(&[("big", &too_big)]).is_err());

        // Bad OP_MSG opcode, responseTo mismatch, & section kind
        let empty = encode_ordered_document(&[("ping", &ok_val)]).unwrap();
        let raw_req = encode_op_msg(1, &empty).unwrap();
        assert!(decode_op_msg(&raw_req, 1).is_err());

        let mut bad_op = raw_req.clone();
        bad_op[8..12].copy_from_slice(&1i32.to_le_bytes());
        bad_op[12..16].copy_from_slice(&2004i32.to_le_bytes());
        assert!(decode_op_msg(&bad_op, 1).is_err());

        let mut bad_sec = raw_req;
        bad_sec[8..12].copy_from_slice(&1i32.to_le_bytes());
        bad_sec[20] = 1;
        assert!(decode_op_msg(&bad_sec, 1).is_err());
    }
}
