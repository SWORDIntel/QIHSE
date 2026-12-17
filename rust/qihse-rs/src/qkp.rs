//! Client-side QKP1 framing through the engine's authenticated transport.
//! No independent crypto implementation or cleartext fallback is provided.
use std::ffi::{c_char, c_int, c_void, CString};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::ptr;

const MAX_PAYLOAD: usize = 16384;

#[derive(Clone, Debug)]
pub struct QkpClientConfig {
    pub identity_dir: PathBuf,
    pub trusted_pubs: Vec<PathBuf>,
    pub node_id: String,
    /// Optional exact signed server label and ML-DSA public key pin.
    pub peer_pin: Option<(String, PathBuf)>,
}

#[repr(C)]
struct QkpConfig {
    dsa_key_path: *const c_char,
    kem_key_path: *const c_char,
    kem_pub_path: *const c_char,
    trusted_pubs: *const *const c_char,
    trusted_count: usize,
    node_id: *const c_char,
    require: bool,
    replication_peer_node_id: *const c_char,
    replication_peer_dsa_pub_path: *const c_char,
    admin_peer_node_id: *const c_char,
    admin_peer_dsa_pub_path: *const c_char,
    migration_peer_node_ids: *const *const c_char,
    migration_peer_dsa_pub_paths: *const *const c_char,
    migration_peer_count: usize,
    recovery_peer_node_id: *const c_char,
    recovery_peer_dsa_pub_path: *const c_char,
}

#[link(name = "qihse")]
extern "C" {
    fn qihse_qkp_client_negotiate(
        fd: c_int,
        config: *const QkpConfig,
        session: *mut *mut c_void,
    ) -> c_int;
    fn qihse_qkp_client_session_is_replication_peer(
        session: *const c_void,
        node_id: *const c_char,
        pub_path: *const c_char,
    ) -> bool;
    fn qihse_qkp_send_sealed(
        session: *mut c_void,
        fd: c_int,
        data: *const c_void,
        len: usize,
    ) -> bool;
    fn qihse_qkp_recv_sealed(session: *mut c_void, fd: c_int, out: *mut u8, cap: usize) -> isize;
    fn qihse_qkp_session_free(session: *mut c_void);
}

fn path_cstr(path: &std::path::Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "QKP path contains NUL"))
}

fn text_cstr(text: &str) -> io::Result<CString> {
    CString::new(text)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "QKP identity contains NUL"))
}

pub struct QkpStream {
    stream: TcpStream,
    session: *mut c_void,
    plaintext: Vec<u8>,
    cursor: usize,
}

// The owning controller is used under its fleet's session lock. The C session
// has no independent thread access; moving the entire controller is safe.
unsafe impl Send for QkpStream {}

impl QkpStream {
    pub fn connect(stream: TcpStream, options: &QkpClientConfig) -> io::Result<Self> {
        if options.trusted_pubs.is_empty()
            || options.node_id.is_empty()
            || options.node_id.len() > 64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QKP requires trusted keys and a 1..64 byte client node id",
            ));
        }
        let key = path_cstr(&options.identity_dir.join("qihse_dsa_key.pem"))?;
        let node_id = text_cstr(&options.node_id)?;
        let pubs = options
            .trusted_pubs
            .iter()
            .map(|p| path_cstr(p))
            .collect::<io::Result<Vec<_>>>()?;
        let pointers = pubs.iter().map(|p| p.as_ptr()).collect::<Vec<_>>();
        let config = QkpConfig {
            dsa_key_path: key.as_ptr(),
            kem_key_path: ptr::null(),
            kem_pub_path: ptr::null(),
            trusted_pubs: pointers.as_ptr(),
            trusted_count: pointers.len(),
            node_id: node_id.as_ptr(),
            require: true,
            replication_peer_node_id: ptr::null(),
            replication_peer_dsa_pub_path: ptr::null(),
            admin_peer_node_id: ptr::null(),
            admin_peer_dsa_pub_path: ptr::null(),
            migration_peer_node_ids: ptr::null(),
            migration_peer_dsa_pub_paths: ptr::null(),
            migration_peer_count: 0,
            recovery_peer_node_id: ptr::null(),
            recovery_peer_dsa_pub_path: ptr::null(),
        };
        let mut session = ptr::null_mut();
        // SAFETY: C strings and pointer array live through negotiation; the
        // engine consumes the connected fd without owning/closing it.
        let result =
            unsafe { qihse_qkp_client_negotiate(stream.as_raw_fd(), &config, &mut session) };
        if result != 0 || session.is_null() {
            if !session.is_null() {
                unsafe { qihse_qkp_session_free(session) };
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "QKP handshake refused",
            ));
        }
        if let Some((label, pub_path)) = &options.peer_pin {
            let pin = (|| -> io::Result<bool> {
                if label.is_empty() || label.len() > 64 {
                    return Ok(false);
                }
                let label = text_cstr(label)?;
                let pub_path = path_cstr(pub_path)?;
                // SAFETY: session is live and C strings remain valid for this call.
                Ok(unsafe {
                    qihse_qkp_client_session_is_replication_peer(
                        session,
                        label.as_ptr(),
                        pub_path.as_ptr(),
                    )
                })
            })();
            if !matches!(pin, Ok(true)) {
                unsafe { qihse_qkp_session_free(session) };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "QKP server peer pin mismatch",
                ));
            }
        }
        Ok(Self {
            stream,
            session,
            plaintext: Vec::new(),
            cursor: 0,
        })
    }
}

impl Drop for QkpStream {
    fn drop(&mut self) {
        unsafe { qihse_qkp_session_free(self.session) };
    }
}

impl Read for QkpStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.cursor == self.plaintext.len() {
            self.plaintext.resize(MAX_PAYLOAD, 0);
            // SAFETY: session and fd remain live and buffer is MAX_PAYLOAD bytes.
            let n = unsafe {
                qihse_qkp_recv_sealed(
                    self.session,
                    self.stream.as_raw_fd(),
                    self.plaintext.as_mut_ptr(),
                    MAX_PAYLOAD,
                )
            };
            if n <= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "QKP sealed receive failed or returned an empty record",
                ));
            }
            self.plaintext.truncate(n as usize);
            self.cursor = 0;
        }
        let n = out.len().min(self.plaintext.len() - self.cursor);
        out[..n].copy_from_slice(&self.plaintext[self.cursor..self.cursor + n]);
        self.cursor += n;
        Ok(n)
    }
}

impl Write for QkpStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // SAFETY: engine chunks commands across bounded authenticated records.
        if unsafe {
            qihse_qkp_send_sealed(
                self.session,
                self.stream.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
            )
        } {
            Ok(data.len())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QKP sealed send failed; stream is dead",
            ))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
