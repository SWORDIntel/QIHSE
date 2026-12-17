//! HTTP bridge: the browser's ONLY door into the fleet
//! (`python/qihse/browser/bridge.py`).
//!
//! Security posture (plan + fable review, all enforced here):
//!
//! * Loopback bind only — a non-loopback bind is refused at startup (shipping
//!   plaintext HTTP + non-Secure cookies off-host is not a configuration the
//!   bridge is willing to be).
//! * No ambient credentials in login mode: each login creates a
//!   [`SessionFleet`] under THAT principal, and idle sessions are torn down
//!   (controllers closed).
//! * Login is rate-limited per source address and does exactly ONE KDF
//!   exchange (single-seed AUTH) per attempt; concurrent logins are bounded;
//!   request bodies and threads are capped.
//! * With WebAuthn required (default) a login for a username with no enrolled
//!   credential FAILS — no silent single-factor mode. The explicit
//!   break-glass flag is `allow_password_only`.
//! * POSTs carry an `X-QIHSE-CSRF` header bound to the session.
//! * Reads execute on the session's own controllers; typed server refusals
//!   (NOPERM/NOAUTH/...) are relayed verbatim — the UI renders them, never
//!   fabricates emptiness.
//! * Guarded actions: allowlist + typed validation + command-bound
//!   single-use WebAuthn UV assertion.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::actions::{ActionArgs, ActionError, ActionRegistry, Arg};
use super::contract::{v1_failure, V1Failure};
use super::fleet::{
    api_error, call_any, call_any_unchecked, federation, reply_to_json, slot_owners_from, snapshot,
    topology, NodeSpec, SessionFleet, IDLE_TIMEOUT_S,
};
use super::http::{
    self, Request, Response, ACCEPT_WAIT, IO_TIMEOUT, KEEP_ALIVE_IDLE, MAX_BODY_BYTES,
    MAX_REQUESTS_PER_CONNECTION,
};
use super::keyspace::{browse, census, fetch, key_meta};
use super::thermal;
use super::webauthn::{token_urlsafe, CredentialStore, RelyingParty, WebAuthnError};
use super::{unix_now, BrowserError, MAX_KEYS_PER_NODE};
use crate::controller::Reply;
use crate::qkp::QkpClientConfig;

#[cfg(test)]
#[path = "bridge_proof_test.rs"]
mod proof_test;

pub const MAX_THREADS: usize = 16;
pub const LOGIN_FAILURES_PER_WINDOW: usize = 5;
pub const LOGIN_WINDOW_S: f64 = 60.0;
pub const LOGIN_SLOTS: usize = 2;
pub const MAX_V1_SESSIONS: usize = 64;
// shortcut: 32 configured seeds, raise only with an explicit fleet/socket budget.
pub const MAX_V1_SEEDS: usize = 32;
pub const LOG_RING_LEN: usize = 4000;
pub const DISPATCH_TOKEN_TTL_S: f64 = 30.0;
pub const LAST_CHALLENGE_TTL_S: f64 = 90.0;
pub const SWEEP_INTERVAL_S: u64 = 30;
pub const LOOPBACK_BINDS: &[&str] = &["127.0.0.1", "::1", "localhost"];
pub const OPERATOR_PRINCIPAL: &str = "GODMODE_OP";
/// Challenge/token scope of the single operator-context "session".
const OPERATOR_SESSION: &str = "bridge";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeMode {
    /// Bridge-scoped operator context — no login wall; reads run under the
    /// principal configured AT STARTUP (deliberate configured mode, never
    /// inferred), mutations still need a FIDO touch.
    Operator,
    /// Per-principal password (+WebAuthn) login.
    Login,
}

#[derive(Clone, Debug)]
pub struct BridgeConfig {
    pub seeds: Vec<NodeSpec>,
    /// Explicit publisher label to seeded controller index; never inferred from topology.
    pub thermal_nodes: Vec<(String, usize)>,
    pub port: u16,
    pub bind: String,
    pub require_webauthn: bool,
    pub allow_password_only: bool,
    pub credentials_path: PathBuf,
    pub mode: BridgeMode,
    pub operator_password: Option<String>,
    pub extra_actions: Option<PathBuf>,
    /// Dashboard build directory (`dashboard/dist`); relative paths resolve
    /// against the working directory, like the Python bridge's repo-relative
    /// default.
    pub dashboard_dist: PathBuf,
    pub rp_id: String,
    pub timeout_ms: u64,
    pub qkp: Option<QkpClientConfig>,
}

#[derive(Debug)]
pub enum BridgeError {
    Config(String),
    WebAuthn(WebAuthnError),
    Actions(ActionError),
    Io(std::io::Error),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(message) => f.write_str(message),
            Self::WebAuthn(error) => write!(f, "credential store: {error}"),
            Self::Actions(error) => write!(f, "extra-actions file: {error}"),
            Self::Io(error) => write!(f, "bridge I/O error: {error}"),
        }
    }
}

impl std::error::Error for BridgeError {}

impl From<WebAuthnError> for BridgeError {
    fn from(error: WebAuthnError) -> Self {
        Self::WebAuthn(error)
    }
}

impl From<ActionError> for BridgeError {
    fn from(error: ActionError) -> Self {
        Self::Actions(error)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Semaphore {
    permits: Mutex<usize>,
    ready: Condvar,
}

impl Semaphore {
    fn new(permits: usize) -> Self {
        Self {
            permits: Mutex::new(permits),
            ready: Condvar::new(),
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Option<Permit> {
        let mut available = lock(&self.permits);
        if *available == 0 {
            return None;
        }
        *available -= 1;
        Some(Permit(Arc::clone(self)))
    }

    /// Queue for a slot like the Python bridge does, but never indefinitely:
    /// the caller must stay responsive.
    fn acquire_within(self: &Arc<Self>, limit: Duration) -> Option<Permit> {
        if let Some(permit) = self.try_acquire() {
            return Some(permit);
        }
        let deadline = Instant::now() + limit;
        let mut available = lock(&self.permits);
        loop {
            if *available > 0 {
                *available -= 1;
                return Some(Permit(Arc::clone(self)));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            available = self
                .ready
                .wait_timeout(available, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
    }

    /// Blocking acquire for callers that may wait (login KDF fan-out bound).
    fn acquire(self: &Arc<Self>) -> Permit {
        let mut available = lock(&self.permits);
        while *available == 0 {
            available = self
                .ready
                .wait(available)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *available -= 1;
        Permit(Arc::clone(self))
    }

    fn release(&self) {
        *lock(&self.permits) += 1;
        self.ready.notify_one();
    }
}

/// RAII permit owning its share of the semaphore: a panicking handler thread
/// still returns its slot, and the permit can move into the thread.
struct Permit(Arc<Semaphore>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct Session {
    username: String,
    csrf: String,
    fleet: Arc<Mutex<SessionFleet>>,
    factor: u8,
    awaiting_2fa: bool,
    factor_completed_ms: Option<u64>,
    #[cfg(test)]
    proof_login: Option<(usize, super::fleet::NativeAuthContext)>,
    last_seen: f64,
    /// dispatch token → (principal, canonical command, expiry).
    action_tokens: HashMap<String, (String, String, f64)>,
}

/// Per-request snapshot of a session (`sid` is already in the caller's
/// cookie). The fleet is shared and serialized by its own lock.
pub struct SessionHandle {
    pub sid: String,
    pub username: String,
    pub csrf: String,
    pub factor: u8,
    pub awaiting_2fa: bool,
    pub fleet: Arc<Mutex<SessionFleet>>,
}

impl SessionHandle {
    fn require_2fa(&self) -> bool {
        self.factor >= 2 && !self.awaiting_2fa
    }
}

fn same_live_session(live: &Session, handle: &SessionHandle) -> bool {
    live.username == handle.username
        && Arc::ptr_eq(&live.fleet, &handle.fleet)
        && unix_now() - live.last_seen <= IDLE_TIMEOUT_S as f64
}

pub struct State {
    mode: BridgeMode,
    api_v1_only: bool,
    port: u16,
    require_webauthn: bool,
    seeds: Vec<NodeSpec>,
    thermal_nodes: Vec<(String, usize)>,
    timeout_ms: u64,
    qkp: Option<QkpClientConfig>,
    dashboard_dist: PathBuf,
    operator_fleet: Option<Arc<Mutex<SessionFleet>>>,
    cred_store: Mutex<CredentialStore>,
    rp: Mutex<RelyingParty>,
    sessions: Mutex<HashMap<String, Session>>,
    login_failures: Mutex<HashMap<String, Vec<f64>>>,
    login_slots: Arc<Semaphore>,
    thread_slots: Arc<Semaphore>,
    /// (scope, purpose) → (challenge value, expiry): navigator.credentials
    /// results cannot echo the challenge back, so the bridge remembers the
    /// last one it issued per scope+purpose.
    last_challenge: Mutex<HashMap<(String, String), (String, f64)>>,
    /// operator-context dispatch tokens (touch → dispatch), bridge-scoped.
    op_action_tokens: Mutex<HashMap<String, (String, String, f64)>>,
    /// kinds: startup | request | auth | webauthn | action | error
    log_ring: Mutex<VecDeque<Value>>,
    registry: ActionRegistry,
}

pub struct Bridge {
    pub state: Arc<State>,
    listener: TcpListener,
}

fn bind_loopback(bind: &str, port: u16) -> Result<TcpListener, BridgeError> {
    let addrs: Vec<SocketAddr> = (bind, port)
        .to_socket_addrs()
        .map_err(|e| BridgeError::Config(format!("cannot resolve bind {bind}:{port}: {e}")))?
        .collect();
    let Some(addr) = addrs.into_iter().find(|addr| addr.ip().is_loopback()) else {
        return Err(BridgeError::Config(format!(
            "refusing non-loopback bind {bind:?}: the bridge serves plaintext HTTP and non-Secure cookies; use SSH port forwarding instead (ssh -L {port}:127.0.0.1:{port})"
        )));
    };
    TcpListener::bind(addr).map_err(BridgeError::Io)
}

impl Bridge {
    /// Validate the configuration, load the credential store and any extra
    /// actions, and bind the loopback listener.
    pub fn bind(config: BridgeConfig) -> Result<Self, BridgeError> {
        Self::bind_with_mode(config, false)
    }

    /// Dedicated v1 listener; legacy `/api/*` routes remain available only
    /// through `bind`, never through the principal-bound operations API.
    pub fn bind_v1(config: BridgeConfig) -> Result<Self, BridgeError> {
        if config.seeds.is_empty() || config.seeds.len() > MAX_V1_SEEDS {
            return Err(BridgeError::Config(
                "v1 requires 1..=32 explicitly seeded nodes".into(),
            ));
        }
        if config.mode != BridgeMode::Login
            || !config.require_webauthn
            || config.allow_password_only
            || config.operator_password.is_some()
            || config.extra_actions.is_some()
        {
            return Err(BridgeError::Config("v1 requires login mode without ambient credentials, password-only bypass or extra actions".into()));
        }
        Self::bind_with_mode(config, true)
    }

    fn bind_with_mode(config: BridgeConfig, api_v1_only: bool) -> Result<Self, BridgeError> {
        thermal::validate_sources(&config.thermal_nodes, config.seeds.len())
            .map_err(BridgeError::Config)?;
        if !LOOPBACK_BINDS.contains(&config.bind.as_str()) {
            return Err(BridgeError::Config(format!(
                "refusing non-loopback bind {:?}: the bridge serves plaintext HTTP and non-Secure cookies; use SSH port forwarding instead (ssh -L {}:127.0.0.1:{})",
                config.bind, config.port, config.port
            )));
        }
        let operator_fleet = if config.mode == BridgeMode::Operator {
            let Some(password) = config.operator_password.clone().filter(|p| !p.is_empty()) else {
                return Err(BridgeError::Config(
                    "operator-context mode needs the operator credential at startup: pass --password or set QIHSE_OPERATOR_PASSWORD (or run with --require-login for per-principal login)".into(),
                ));
            };
            let fleet =
                SessionFleet::new(config.seeds.clone(), OPERATOR_PRINCIPAL.into(), password)
                    .map(|fleet| {
                        fleet
                            .with_timeout(config.timeout_ms)
                            .with_qkp(config.qkp.clone())
                    })
                    .map_err(|error| BridgeError::Config(error.to_string()))?;
            eprintln!(
                "[browse] OPERATOR CONTEXT: reads run as {OPERATOR_PRINCIPAL} from the startup credential; loopback only; guarded actions still require a FIDO touch"
            );
            Some(Arc::new(Mutex::new(fleet)))
        } else {
            None
        };
        let require_webauthn = config.require_webauthn && !config.allow_password_only;
        let mut registry = if api_v1_only {
            ActionRegistry::builtins()
        } else {
            ActionRegistry::legacy()
        };
        if let Some(path) = &config.extra_actions {
            let added = registry.load_extra(path, |line| eprintln!("[browse] {line}"))?;
            eprintln!(
                "[browse] {added} extra action(s) loaded from {}",
                path.display()
            );
        }
        let cred_store = CredentialStore::load(&config.credentials_path)?;
        let enrolled = cred_store.usernames().len();
        let listener = bind_loopback(&config.bind, config.port)?;
        let port = listener.local_addr().map_err(BridgeError::Io)?.port();
        let rp = RelyingParty::new(port, &config.rp_id);
        let node_list = config
            .seeds
            .iter()
            .map(NodeSpec::addr)
            .collect::<Vec<_>>()
            .join(",");
        let state = Arc::new(State {
            mode: config.mode,
            api_v1_only,
            port,
            require_webauthn,
            seeds: config.seeds,
            thermal_nodes: config.thermal_nodes,
            timeout_ms: config.timeout_ms,
            qkp: config.qkp,
            dashboard_dist: config.dashboard_dist,
            operator_fleet,
            cred_store: Mutex::new(cred_store),
            rp: Mutex::new(rp),
            sessions: Mutex::new(HashMap::new()),
            login_failures: Mutex::new(HashMap::new()),
            login_slots: Arc::new(Semaphore::new(LOGIN_SLOTS)),
            thread_slots: Arc::new(Semaphore::new(MAX_THREADS)),
            last_challenge: Mutex::new(HashMap::new()),
            op_action_tokens: Mutex::new(HashMap::new()),
            log_ring: Mutex::new(VecDeque::new()),
            registry,
        });
        state.log(
            "startup",
            format!(
                "bridge up mode={:?} port={port} nodes={node_list}",
                config.mode
            ),
        );
        state.log(
            "startup",
            format!(
                "credential store {}: {enrolled} enrolled user(s); webauthn {}",
                config.credentials_path.display(),
                if require_webauthn {
                    "required"
                } else {
                    "not required"
                }
            ),
        );
        Ok(Self { state, listener })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr().expect("bound listener")
    }

    /// Accept loop. Never returns under normal operation; the idle-session
    /// sweeper runs beside it.
    pub fn serve(self) -> ! {
        let Bridge { state, listener } = self;
        let port = state.port;
        let nodes = state
            .seeds
            .iter()
            .map(NodeSpec::addr)
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!("[browse] bridge on http://localhost:{port} (nodes: {nodes})");
        eprintln!(
            "[browse] open http://localhost:{port} — over SSH: ssh -L {port}:127.0.0.1:{port}"
        );
        {
            let state = state.clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(SWEEP_INTERVAL_S));
                state.sweep_idle(IDLE_TIMEOUT_S as f64);
            });
        }
        let waiting = Arc::new(AtomicBool::new(false));
        loop {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let Some(permit) = state.thread_slots.try_acquire() else {
                        // Keep one bounded waiter for a normal dashboard burst,
                        // but never stall the sole accept loop behind it.
                        if waiting.swap(true, Ordering::AcqRel) {
                            shed_connection(&mut stream);
                            state.log("error", "connection limit reached; request shed (503)");
                            continue;
                        }
                        let state = state.clone();
                        let failed = state.clone();
                        let waiting_worker = waiting.clone();
                        let peer_ip = peer.ip();
                        if thread::Builder::new()
                            .name("qihse-browser-wait".into())
                            .spawn(move || {
                                let permit = state.thread_slots.acquire_within(ACCEPT_WAIT);
                                waiting_worker.store(false, Ordering::Release);
                                if let Some(permit) = permit {
                                    handle_connection(&state, stream, peer_ip, permit);
                                } else {
                                    shed_connection(&mut stream);
                                    state.log(
                                        "error",
                                        "connection wait expired; request shed (503)",
                                    );
                                }
                            })
                            .is_err()
                        {
                            waiting.store(false, Ordering::Release);
                            failed.log("error", "could not spawn a connection waiter");
                        }
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let state = state.clone();
                    let failed = state.clone();
                    let peer_ip = peer.ip();
                    // Builder::spawn returns an error instead of panicking
                    // when the OS refuses a thread; the accept loop survives
                    // and the moved-in permit is released with the closure.
                    if thread::Builder::new()
                        .name("qihse-browser-conn".into())
                        .spawn(move || handle_connection(&state, stream, peer_ip, permit))
                        .is_err()
                    {
                        failed.log(
                            "error",
                            "could not spawn a connection thread; connection dropped",
                        );
                    }
                }
                Err(error) => {
                    state.log("error", format!("accept: {error}"));
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

fn shed_connection(stream: &mut TcpStream) {
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let body = br#"{"error_class":"BUSY","message":"bridge is at its connection limit"}"#;
    let _ = write!(
        stream,
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
}

fn handle_connection(state: &Arc<State>, mut stream: TcpStream, peer: IpAddr, permit: Permit) {
    let _permit = permit;
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    let mut first = true;
    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        // A first request (and every header/body phase) gets the full I/O
        // timeout. A keep-alive connection idling BETWEEN requests is closed
        // after KEEP_ALIVE_IDLE so it cannot pin a thread slot: browsers keep
        // several sockets per origin open, and idle sockets must not starve
        // new requests.
        let _ = stream.set_read_timeout(Some(if first { IO_TIMEOUT } else { KEEP_ALIVE_IDLE }));
        first = false;
        let request = match http::read_request(&mut reader, &mut stream) {
            Ok(Some(request)) => request,
            Ok(None) => break,
            Err(error) => {
                let _ = http::write_response(&mut stream, &error.response(), false);
                break;
            }
        };
        let started = Instant::now();
        let versioned =
            request.path.starts_with("/api/v1/") || request.path.starts_with("/api/v2/");
        let response = if !loopback_host(state, &request, !state.api_v1_only) {
            if state.api_v1_only {
                V1Failure::new(403, "ORIGIN", "loopback HTTP Host required").response()
            } else {
                err_json(403, "ORIGIN", "loopback HTTP Host required")
            }
        } else if !state.api_v1_only && versioned {
            V1Failure::new(
                404,
                "NOT_FOUND",
                "versioned routes require a dedicated listener",
            )
            .response()
        } else if state.api_v1_only && !versioned {
            if request.method == "GET" && !request.path.starts_with("/api/") {
                serve_v1_static(state, &request.path)
            } else {
                V1Failure::new(404, "NOT_FOUND", "v1 routes only").response()
            }
        } else {
            match request.method.as_str() {
                "GET" => route_get(state, peer, &request),
                "POST" if request.path.starts_with("/api/v1/") => {
                    route_v1_post(state, peer, &request)
                }
                "POST" if request.path.starts_with("/api/v2/") => {
                    V1Failure::new(501, "UNSUPPORTED", "v2 mutations are not authorized").response()
                }
                "POST" => route_post(state, peer, &request),
                _ => Response::json(
                    501,
                    &json!({"error_class": "BAD_METHOD", "message": format!("unsupported method ({})", request.method)}),
                ),
            }
        };
        state.log(
            "request",
            format!(
                "{} {} {} {}ms",
                request.method,
                request.path,
                response.status,
                started.elapsed().as_millis()
            ),
        );
        let keep_alive = request.keep_alive;
        if http::write_response(&mut stream, &response, keep_alive).is_err() || !keep_alive {
            break;
        }
    }
}

impl State {
    pub fn log(&self, kind: &str, message: impl Into<String>) {
        let message = message.into();
        let ts = (unix_now() * 1000.0).round() / 1000.0;
        let entry = json!({"ts": ts, "kind": kind, "msg": message});
        {
            let mut ring = lock(&self.log_ring);
            if ring.len() >= LOG_RING_LEN {
                ring.pop_front();
            }
            ring.push_back(entry);
        }
        // As in the Python bridge: the ring is the view (`/api/log`); stderr
        // carries errors only, and a failed stderr write must not panic a
        // handler thread.
        if kind == "error" {
            let _ = writeln!(std::io::stderr().lock(), "[browse] {ts} [{kind}] {message}");
        }
    }

    pub fn log_tail(&self, limit: usize) -> Vec<Value> {
        let ring = lock(&self.log_ring);
        ring.iter()
            .skip(ring.len().saturating_sub(limit))
            .cloned()
            .collect()
    }

    fn cookie_sid(request: &Request) -> Option<String> {
        let raw = request.header("Cookie")?;
        let mut sid = None;
        for part in raw.split(';').map(str::trim) {
            if part == "qihse_browse" {
                return None;
            }
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            if key == "qihse_browse" {
                if sid.is_some() || value.is_empty() {
                    return None;
                }
                sid = Some(value.to_owned());
            }
        }
        sid
    }

    fn get_session(&self, request: &Request) -> Option<SessionHandle> {
        let sid = Self::cookie_sid(request)?;
        let mut sessions = lock(&self.sessions);
        let session = sessions.get_mut(&sid)?;
        let now = unix_now();
        if now - session.last_seen > IDLE_TIMEOUT_S as f64 {
            let expired = sessions.remove(&sid)?;
            drop(sessions);
            lock(&expired.fleet).close();
            return None;
        }
        session.last_seen = now;
        Some(SessionHandle {
            sid,
            username: session.username.clone(),
            csrf: session.csrf.clone(),
            factor: session.factor,
            awaiting_2fa: session.awaiting_2fa,
            fleet: session.fleet.clone(),
        })
    }

    /// Internal prerequisite only: a factor-complete live SID and its original
    /// authenticated RESP socket agree on the principal. This metadata is not
    /// a KEYSTONE proof and cannot authorize a derived read.
    #[allow(dead_code)] // No issuer call site until KEYSTONE challenge and signer contracts exist.
    fn verified_auth_context(
        &self,
        sid: &str,
        node: usize,
    ) -> Result<super::fleet::NativeAuthContext, BrowserError> {
        if self.mode != BridgeMode::Login || !self.require_webauthn {
            return Err(BrowserError::BadArg(
                "factor-complete login required".into(),
            ));
        }
        let sessions = lock(&self.sessions);
        let session = sessions
            .get(sid)
            .filter(|s| {
                s.factor >= 2
                    && !s.awaiting_2fa
                    && s.factor_completed_ms.is_some_and(|ms| ms > 0)
                    && unix_now() - s.last_seen <= IDLE_TIMEOUT_S as f64
            })
            .ok_or_else(|| BrowserError::BadArg("live factor-complete SID required".into()))?;
        let context = lock(&session.fleet).auth_context(node, &session.username);
        context
    }

    fn drop_session(&self, sid: &str) {
        let session = lock(&self.sessions).remove(sid);
        if let Some(session) = session {
            lock(&session.fleet).close();
        }
    }

    fn sweep_idle(&self, idle_s: f64) {
        let now = unix_now();
        let stale: Vec<(String, Session)> = {
            // Select and remove under one lock so a request cannot refresh a selected SID.
            let mut sessions = lock(&self.sessions);
            let expired: Vec<String> = sessions
                .iter()
                .filter(|(_, session)| now - session.last_seen > idle_s)
                .map(|(sid, _)| sid.clone())
                .collect();
            expired
                .into_iter()
                .filter_map(|sid| sessions.remove(&sid).map(|session| (sid, session)))
                .collect()
        };
        for (sid, session) in stale {
            lock(&session.fleet).close();
            let head: String = sid.chars().take(8).collect();
            self.log(
                "auth",
                format!("session idle-timeout, controllers torn down ({head}…)"),
            );
        }
    }

    fn update_session(&self, sid: &str, update: impl FnOnce(&mut Session)) {
        if let Some(session) = lock(&self.sessions).get_mut(sid) {
            update(session);
        }
    }

    /// Install a freshly authenticated session; returns (sid, csrf).
    fn install_session(
        &self,
        username: String,
        mut fleet: SessionFleet,
    ) -> Result<(String, String), WebAuthnError> {
        let sid = token_urlsafe(32)?;
        let csrf = token_urlsafe(24)?;
        let mut sessions = lock(&self.sessions);
        if self.api_v1_only && sessions.len() >= MAX_V1_SESSIONS {
            fleet.close();
            return Err(WebAuthnError {
                code: "BUSY",
                message: "v1 session limit reached".into(),
            });
        }
        sessions.insert(
            sid.clone(),
            Session {
                username,
                csrf: csrf.clone(),
                fleet: Arc::new(Mutex::new(fleet)),
                factor: 1,
                awaiting_2fa: true,
                factor_completed_ms: None,
                #[cfg(test)]
                proof_login: None,
                last_seen: unix_now(),
                action_tokens: HashMap::new(),
            },
        );
        Ok((sid, csrf))
    }

    fn pop_pending_challenge(&self, scope: &str, purpose: &str) -> String {
        // single-use
        match lock(&self.last_challenge).remove(&(scope.to_owned(), purpose.to_owned())) {
            Some((value, expires)) if unix_now() < expires => value,
            _ => String::new(),
        }
    }

    fn login_blocked(&self, ip: &str) -> bool {
        let now = unix_now();
        let mut failures = lock(&self.login_failures);
        let window: Vec<f64> = failures
            .get(ip)
            .map(|times| {
                times
                    .iter()
                    .copied()
                    .filter(|t| now - t < LOGIN_WINDOW_S)
                    .collect()
            })
            .unwrap_or_default();
        let blocked = window.len() >= LOGIN_FAILURES_PER_WINDOW;
        failures.insert(ip.to_owned(), window);
        blocked
    }

    fn note_login_failure(&self, ip: &str) {
        lock(&self.login_failures)
            .entry(ip.to_owned())
            .or_default()
            .push(unix_now());
    }

    /// The fleet a request runs on: the session's own, or the startup
    /// operator fleet.
    fn fleet_for(&self, session: Option<&SessionHandle>) -> Arc<Mutex<SessionFleet>> {
        match session {
            Some(session) => session.fleet.clone(),
            None => self
                .operator_fleet
                .clone()
                .expect("operator mode has an operator fleet"),
        }
    }

    fn action_token_peek(&self, session: Option<&SessionHandle>, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        let (principal, entry) = match session {
            None => (
                OPERATOR_PRINCIPAL,
                lock(&self.op_action_tokens).get(token).cloned(),
            ),
            Some(handle) => {
                let sessions = lock(&self.sessions);
                let current = sessions.get(&handle.sid)?;
                if current.username != handle.username {
                    return None;
                }
                (
                    handle.username.as_str(),
                    current.action_tokens.get(token).cloned(),
                )
            }
        };
        entry.and_then(|(owner, command, expires)| {
            (owner == principal && unix_now() <= expires).then_some(command)
        })
    }

    fn action_token_take(&self, session: Option<&SessionHandle>, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        let (principal, entry) = match session {
            None => (
                OPERATOR_PRINCIPAL,
                lock(&self.op_action_tokens).remove(token),
            ),
            Some(handle) => {
                let mut sessions = lock(&self.sessions);
                let current = sessions.get_mut(&handle.sid)?;
                if current.username != handle.username {
                    return None;
                }
                (
                    handle.username.as_str(),
                    current.action_tokens.remove(token),
                )
            }
        };
        entry.and_then(|(owner, command, expires)| {
            (owner == principal && unix_now() <= expires).then_some(command)
        })
    }

    fn action_token_insert(
        &self,
        session: Option<&SessionHandle>,
        token: String,
        canonical: String,
    ) -> bool {
        let expires = unix_now() + DISPATCH_TOKEN_TTL_S;
        match session {
            None => {
                let mut tokens = lock(&self.op_action_tokens);
                tokens.retain(|_, (_, _, expiry)| *expiry >= unix_now());
                tokens.insert(token, (OPERATOR_PRINCIPAL.into(), canonical, expires));
            }
            Some(handle) => {
                let mut sessions = lock(&self.sessions);
                let Some(live) = sessions.get_mut(&handle.sid) else {
                    return false;
                };
                if !same_live_session(live, handle) || live.factor < 2 || live.awaiting_2fa {
                    return false;
                }
                let now = unix_now();
                live.action_tokens
                    .retain(|_, (_, _, expiry)| *expiry >= now);
                live.action_tokens
                    .insert(token, (handle.username.clone(), canonical, expires));
            }
        }
        true
    }
}

// ── request helpers ────────────────────────────────────────────────────────

fn err_json(status: u16, class: &str, message: &str) -> Response {
    Response::json(status, &json!({"error_class": class, "message": message}))
}

fn error_200(error: &BrowserError) -> Response {
    Response::json(200, &json!({ "error": api_error(error) }))
}

fn ok_true() -> Response {
    Response::json(200, &json!({"ok": true}))
}

fn sf_blocked() -> Response {
    err_json(
        403,
        "TWO_FACTOR_REQUIRED",
        "guarded actions require a two-factor session",
    )
}

fn cookie_header(sid: &str) -> (String, String) {
    (
        "Set-Cookie".into(),
        format!("qihse_browse={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"),
    )
}

fn read_json(request: &Request) -> Option<Value> {
    if request.body.is_empty() || request.body.len() > MAX_BODY_BYTES {
        return None;
    }
    match serde_json::from_slice::<Value>(&request.body) {
        Ok(value) if value.is_object() => Some(value),
        _ => None,
    }
}

fn str_field<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or("")
}

fn object_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    value.get(name).filter(|field| field.is_object())
}

fn action_args(value: Option<&Value>, legacy_state: bool) -> Result<ActionArgs, ActionError> {
    let Some(value) = value else {
        return Ok(ActionArgs::new());
    };
    let Value::Object(map) = value else {
        return Err(ActionError {
            code: "BAD_ARG",
            message: "args must be a JSON object".into(),
        });
    };
    let mut args = ActionArgs::new();
    for (key, value) in map {
        let arg = match value {
            Value::Number(number) => number.as_i64().map(Arg::Int),
            Value::String(text) => Some(Arg::Text(text.clone())),
            Value::Bool(flag) => Some(Arg::Bool(*flag)),
            _ => None,
        }
        .ok_or_else(|| ActionError {
            code: "BAD_ARG",
            message: format!("invalid argument {key}"),
        })?;
        args.insert(key.clone(), arg);
    }
    if legacy_state {
        if let Some(Arg::Text(state)) = args.get_mut("state") {
            state.make_ascii_uppercase();
        }
    }
    Ok(args)
}

fn csrf_ok(request: &Request, csrf: &str) -> bool {
    let Some(presented) = request.header("X-QIHSE-CSRF") else {
        return false;
    };
    let (a, b) = (presented.as_bytes(), csrf.as_bytes());
    // Constant-time compare: the token must not leak through timing.
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

fn is_hex_dash(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn name_arg(name: &Value) -> String {
    match name {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Server-verified predicate: the SYSTEM-domain gate on `FEDERATION.*`
/// decides, not a username match.
fn is_system_principal(fleet: &mut SessionFleet) -> bool {
    matches!(
        call_any_unchecked(fleet, &[b"FEDERATION", b"STATUS"]),
        Ok((_, reply)) if !matches!(reply, Reply::Error { .. })
    )
}

fn call_value(fleet: &mut SessionFleet, args: &[&[u8]]) -> Result<Value, BrowserError> {
    call_any(fleet, args).map(|(_, reply)| reply_to_json(&reply))
}

/// Python's per-item pattern: the value, or `<label>_error`.
fn embed(out: &mut Value, fleet: &mut SessionFleet, label: &str, args: &[&[u8]]) {
    match call_value(fleet, args) {
        Ok(value) => out[label] = value,
        Err(error) => {
            let key = format!("{label}_error");
            out[key.as_str()] = json!(api_error(&error));
        }
    }
}

// ── GET ────────────────────────────────────────────────────────────────────

fn route_get(state: &Arc<State>, _peer: IpAddr, request: &Request) -> Response {
    let path = request.path.as_str();
    if path.starts_with("/api/v1/") {
        return route_v1_get(state, request);
    }
    if path.starts_with("/api/v2/") {
        return route_v2_get(state, request);
    }
    if path == "/" || !path.starts_with("/api/") {
        return serve_static(state, path);
    }
    if state.mode == BridgeMode::Operator {
        let fleet = state.fleet_for(None);
        let mut fleet = lock(&fleet);
        match route_get_api(state, request, &mut fleet, None) {
            Ok(response) => response,
            Err(error) => error_200(&error),
        }
    } else {
        let Some(session) = state.get_session(request) else {
            return err_json(401, "NOAUTH", "no session; log in first");
        };
        if session.awaiting_2fa && state.require_webauthn {
            return err_json(401, "TWO_FACTOR_PENDING", "complete the WebAuthn ceremony");
        }
        let mut fleet = lock(&session.fleet);
        match route_get_api(state, request, &mut fleet, Some(&session)) {
            Ok(response) => response,
            Err(error) => error_200(&error),
        }
    }
}

/// Additive opt-in typed reads on the dedicated, login-only listener. Other
/// collection paths remain blocked until the server proves bounded cursors.
fn route_v2_get(state: &Arc<State>, request: &Request) -> Response {
    if !state.api_v1_only {
        return V1Failure::new(404, "NOT_FOUND", "v2 requires a dedicated listener").response();
    }
    if state.mode != BridgeMode::Login {
        return V1Failure::new(403, "NOPERM", "v2 requires per-principal login mode").response();
    }
    if !loopback_host(state, request, false) {
        return V1Failure::new(403, "ORIGIN", "loopback HTTP Host required").response();
    }
    let Some(session) = state.get_session(request) else {
        return V1Failure::new(401, "NOAUTH", "no session; log in first").response();
    };
    if session.awaiting_2fa && state.require_webauthn {
        return V1Failure::new(401, "TWO_FACTOR_PENDING", "complete the WebAuthn ceremony")
            .response();
    }
    if matches!(
        request.path.as_str(),
        "/api/v2/introspection/qkp" | "/api/v2/introspection/crl" | "/api/v2/introspection/bus"
    ) {
        let node = match super::v2::introspection_node(&request.raw_query, state.seeds.len()) {
            Ok(node) => node,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return if request.path == "/api/v2/introspection/qkp" {
            super::v2::qkp(&mut *fleet, node)
        } else if request.path == "/api/v2/introspection/crl" {
            super::v2::crl(&mut *fleet, node)
        } else {
            super::v2::bus(&mut *fleet, node)
        };
    }
    if request.path == "/api/v2/key" {
        let args = match super::v2::KeyQuery::parse(&request.raw_query, state.seeds.len()) {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::key(&mut *fleet, args);
    }
    if request.path == "/api/v2/keys" {
        let args = match super::v2::KeysQuery::parse(&request.raw_query, state.seeds.len()) {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::keys(&mut fleet, &session.sid, &session.username, args);
    }
    if request.path == "/api/v2/hash/page" {
        let args = match super::v2::HashPageQuery::parse(&request.raw_query, state.seeds.len()) {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::hash_page(&mut fleet, &session.sid, &session.username, args);
    }
    if request.path == "/api/v2/set/page" {
        let args = match super::v2::SetPageQuery::parse(&request.raw_query, state.seeds.len()) {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::set_page(&mut fleet, &session.sid, &session.username, args);
    }
    if request.path == "/api/v2/zset/page" {
        let args = match super::v2::ZsetPageQuery::parse(&request.raw_query, state.seeds.len()) {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::zset_page(&mut fleet, &session.sid, &session.username, args);
    }
    if request.path == "/api/v2/federation/namespaces/page" {
        let args = match super::v2::NamespacePageQuery::parse(&request.raw_query, state.seeds.len())
        {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::namespace_page(&mut fleet, &session.sid, &session.username, args);
    }
    if request.path == "/api/v2/list/page" {
        let args = match super::v2::ListPageQuery::parse(&request.raw_query, state.seeds.len()) {
            Ok(args) => args,
            Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
        };
        let mut fleet = lock(&session.fleet);
        return super::v2::list_page(&mut fleet, &session.sid, &session.username, args);
    }
    if request.path == "/api/v2/federation/gossip" {
        let (node, sender, boot) =
            match super::v2::gossip_query(&request.raw_query, state.seeds.len()) {
                Ok(args) => args,
                Err(message) => return V1Failure::new(400, "BAD_ARG", message).response(),
            };
        let mut fleet = lock(&session.fleet);
        return super::v2::gossip_status(&mut *fleet, node, &sender, &boot);
    }
    if !request.query.is_empty() || !request.raw_query.is_empty() {
        return V1Failure::new(400, "BAD_ARG", "v2 read takes no query arguments").response();
    }
    match request.path.as_str() {
        "/api/v2/whoami" => {
            let fleet = lock(&session.fleet);
            super::v2::whoami(&session.username, session.factor, fleet.nodes())
        }
        "/api/v2/federation/status" => {
            let mut fleet = lock(&session.fleet);
            super::v2::federation_status(&mut *fleet)
        }
        "/api/v2/records/census"
        | "/api/v2/fabric"
        | "/api/v2/pubsub"
        | "/api/v2/overview"
        | "/api/v2/cluster"
        | "/api/v2/federation/trust"
        | "/api/v2/federation/namespaces" => V1Failure::new(
            501,
            "UNSUPPORTED",
            "no proven bounded principal-bound v2 read",
        )
        .response(),
        _ => V1Failure::new(404, "NOT_FOUND", "unknown v2 route").response(),
    }
}

/// Only the frozen v1 allowlist is routable; unproven retrievals are refused
/// before touching a controller (including the legacy KEYS/census path).
fn loopback_host(state: &State, request: &Request, legacy: bool) -> bool {
    let allowed = [
        format!("127.0.0.1:{}", state.port),
        format!("localhost:{}", state.port),
        format!("[::1]:{}", state.port),
    ];
    let mut hosts = request
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("host"));
    matches!(hosts.next(), Some((_, host)) if allowed.iter().any(|item| item == host)
        || (legacy && matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]")))
        && hosts.next().is_none()
}

fn route_v1_get(state: &Arc<State>, request: &Request) -> Response {
    if state.mode != BridgeMode::Login {
        return V1Failure::new(403, "NOPERM", "v1 requires per-principal login mode").response();
    }
    if !loopback_host(state, request, false) {
        return V1Failure::new(403, "ORIGIN", "loopback HTTP Host required").response();
    }
    let Some(session) = state.get_session(request) else {
        return V1Failure::new(401, "NOAUTH", "no session; log in first").response();
    };
    if session.awaiting_2fa && state.require_webauthn {
        return V1Failure::new(401, "TWO_FACTOR_PENDING", "complete the WebAuthn ceremony")
            .response();
    }
    let path = request.path.as_str();
    match path {
        "/api/v1/whoami" => {
            let normalized = Request {
                method: request.method.clone(),
                path: "/api/whoami".into(),
                query: request.query.clone(),
                raw_query: request.raw_query.clone(),
                headers: request.headers.clone(),
                body: request.body.clone(),
                keep_alive: request.keep_alive,
            };
            let mut fleet = lock(&session.fleet);
            match route_get_api(state, &normalized, &mut fleet, Some(&session)) {
                Ok(response) => response,
                Err(error) => v1_failure(&error).response(),
            }
        }
        "/api/v1/federation/status" => {
            let mut fleet = lock(&session.fleet);
            let summary = federation(&mut *fleet);
            if let Some(error) = super::contract::federation_failure(&summary) {
                error.response()
            } else if summary["status"].is_object() {
                Response::json(200, &summary)
            } else {
                V1Failure::new(502, "BRIDGE_CLIENT", "invalid federation status reply").response()
            }
        }
        "/api/v1/key" | "/api/v1/keys" => {
            if path == "/api/v1/key" {
                let name = request.query.get("name").map(String::as_str).unwrap_or("");
                if name.is_empty() || name.len() > 512 {
                    return V1Failure::new(400, "BAD_ARG", "name required (<= 512 bytes)")
                        .response();
                }
            }
            if path == "/api/v1/keys"
                && request
                    .query
                    .get("pattern")
                    .is_some_and(|pattern| pattern.len() > 256)
            {
                return V1Failure::new(400, "BAD_ARG", "pattern too long").response();
            }
            if let Some(node) = request.query.get("node") {
                if node.is_empty()
                    || !node.bytes().all(|byte| byte.is_ascii_digit())
                    || node
                        .parse::<usize>()
                        .ok()
                        .filter(|index| *index < state.seeds.len())
                        .is_none()
                {
                    return V1Failure::new(400, "BAD_ARG", "node must identify a seeded node")
                        .response();
                }
            }
            V1Failure::new(
                501,
                "UNSUPPORTED",
                "key retrieval is unavailable until bounded retrieval is approved",
            )
            .response()
        }
        "/api/v1/actions" => {
            let mut actions: Vec<_> = ActionRegistry::builtins()
                .schema()
                .into_iter()
                .filter(|action| action["name"] != "moveslots")
                .collect();
            if let Some(action) = actions
                .iter_mut()
                .find(|action| action["name"] == "fed_state")
            {
                action["args"][0]["values"] = json!([
                    "connected",
                    "degraded",
                    "fenced",
                    "isolated",
                    "maintenance",
                    "recovering"
                ]);
            }
            Response::json(200, &json!({ "actions": actions }))
        }
        "/api/v1/records/census"
        | "/api/v1/overview"
        | "/api/v1/cluster"
        | "/api/v1/cluster/groups"
        | "/api/v1/introspection/qkp"
        | "/api/v1/introspection/bus"
        | "/api/v1/introspection/crl"
        | "/api/v1/federation/trust"
        | "/api/v1/federation/namespaces"
        | "/api/v1/federation/leases"
        | "/api/v1/federation/conflicts"
        | "/api/v1/federation/rejoin"
        | "/api/v1/federation/repl"
        | "/api/v1/federation/gossip"
        | "/api/v1/federation/epoch"
        | "/api/v1/federation/groups"
        | "/api/v1/fabric"
        | "/api/v1/tasks"
        | "/api/v1/pubsub"
        | "/api/v1/journal"
        | "/api/v1/metrics"
        | "/api/v1/log"
        | "/api/v1/thermal"
        | "/api/v1/fleet/thermal"
        | "/api/v1/vector/search"
        | "/api/v1/search"
        | "/api/v1/cluster/moveslots" => V1Failure::new(
            501,
            "UNSUPPORTED",
            "no bounded, principal-bound v1 retrieval path",
        )
        .response(),
        _ => V1Failure::new(404, "NOT_FOUND", "unknown v1 route").response(),
    }
}

fn route_get_api(
    state: &Arc<State>,
    request: &Request,
    fleet: &mut SessionFleet,
    session: Option<&SessionHandle>,
) -> Result<Response, BrowserError> {
    let path = request.path.as_str();
    let qs = |name: &str| request.query.get(name).map(String::as_str).unwrap_or("");

    if path == "/api/whoami" {
        let enrolled = !lock(&state.cred_store).usernames().is_empty();
        let nodes: Vec<String> = state.seeds.iter().map(NodeSpec::addr).collect();
        if let Some(session) = session {
            return Ok(Response::json(
                200,
                &json!({
                    "mode": "login",
                    "username": session.username,
                    "factor": session.factor,
                    "nodes": fleet.nodes().iter().map(NodeSpec::addr).collect::<Vec<_>>(),
                    "csrf": session.csrf,
                    "enrolled": enrolled,
                    "system_principal": is_system_principal(fleet),
                }),
            ));
        }
        return Ok(Response::json(
            200,
            &json!({
                "mode": "operator-context",
                "username": OPERATOR_PRINCIPAL,
                "factor": 0,
                "nodes": nodes,
                "csrf": "",
                "enrolled": enrolled,
                "system_principal": true,
            }),
        ));
    }
    if path == "/api/overview" {
        let mut value = serde_json::to_value(snapshot(fleet)).unwrap_or_else(|_| json!({}));
        value["topology"] = serde_json::to_value(topology(fleet)).unwrap_or_else(|_| json!({}));
        return Ok(Response::json(200, &value));
    }
    if path == "/api/cluster" {
        let current_topology = topology(fleet);
        return Ok(Response::json(
            200,
            &json!({
                "owners": slot_owners_from(&current_topology),
                "topology": current_topology,
            }),
        ));
    }
    if path == "/api/thermal" || path == "/api/fleet/thermal" {
        if session.is_none() {
            return Ok(err_json(
                403,
                "NOPERM",
                "thermal requires a caller login session",
            ));
        }
        if !request.query.is_empty() {
            return Ok(err_json(400, "BAD_ARG", "thermal takes no query arguments"));
        }
        let status = if state.thermal_nodes.is_empty() {
            503
        } else {
            200
        };
        return Ok(Response::json(
            status,
            &thermal::fleet(fleet, &state.thermal_nodes),
        ));
    }
    if path == "/api/federation/status" {
        return Ok(Response::json(200, &federation(fleet)));
    }
    if path == "/api/federation/trust" {
        return Ok(Response::json(200, &fed_trust(fleet)?));
    }
    if path == "/api/federation/namespaces" {
        let namespaces = call_value(fleet, &[b"FEDERATION", b"NS.LIST"])?;
        return Ok(Response::json(200, &json!({ "namespaces": namespaces })));
    }
    if path == "/api/federation/leases" {
        return Ok(Response::json(200, &fed_leases(fleet)?));
    }
    if path == "/api/federation/conflicts" {
        let conflicts = call_value(fleet, &[b"FEDERATION", b"CONFLICT.LIST"])?;
        return Ok(Response::json(200, &json!({ "conflicts": conflicts })));
    }
    if path == "/api/federation/rejoin" {
        let status = call_value(fleet, &[b"FEDERATION", b"REJOIN.STATUS"])?;
        let mut out = json!({ "status": status });
        embed(&mut out, fleet, "steps", &[b"FEDERATION", b"REJOIN.STEPS"]);
        return Ok(Response::json(200, &out));
    }
    if path == "/api/federation/repl" {
        let repl = call_value(fleet, &[b"REPL.STATUS"])?;
        return Ok(Response::json(200, &json!({ "repl": repl })));
    }
    if path == "/api/federation/gossip" {
        let (node, boot) = (qs("node"), qs("boot"));
        if !is_hex_dash(node, 64) || !is_hex_dash(boot, 64) {
            return Ok(err_json(400, "BAD_ARG", "node and boot are required"));
        }
        let gossip = call_value(
            fleet,
            &[
                b"FEDERATION",
                b"GOSSIP.STATUS",
                node.as_bytes(),
                boot.as_bytes(),
            ],
        )?;
        return Ok(Response::json(200, &json!({ "gossip": gossip })));
    }
    if path == "/api/federation/epoch" {
        let mut out = json!({});
        embed(
            &mut out,
            fleet,
            "current",
            &[b"FEDERATION", b"EPOCH.CURRENT"],
        );
        return Ok(Response::json(200, &out));
    }
    if path == "/api/federation/groups" || path == "/api/cluster/groups" {
        let federation_groups = path == "/api/federation/groups";
        let listing = if federation_groups {
            call_value(fleet, &[b"FEDERATION", b"GROUP.LIST"])?
        } else {
            call_value(fleet, &[b"GROUP.LIST"])?
        };
        let Value::Array(names) = &listing else {
            return Err(BrowserError::WrongReply("GROUP.LIST array"));
        };
        let mut groups = Vec::new();
        for name in names.iter().take(50) {
            let name = name_arg(name);
            let mut record = json!({ "name": name });
            // Federation groups render GROUP.SHOW under "show"; cluster
            // groups render GROUP.STATUS under "status".
            let label = if federation_groups { "show" } else { "status" };
            let args: Vec<&[u8]> = if federation_groups {
                vec![b"FEDERATION", b"GROUP.SHOW", name.as_bytes()]
            } else {
                vec![b"GROUP.STATUS", name.as_bytes()]
            };
            match call_value(fleet, &args) {
                Ok(value) => record[label] = value,
                Err(error) => {
                    let key = format!("{label}_error");
                    record[key.as_str()] = json!(api_error(&error));
                }
            }
            groups.push(record);
        }
        return Ok(Response::json(
            200,
            &json!({ "groups": groups, "truncated": names.len() > 50 }),
        ));
    }
    if path == "/api/fabric" {
        let caps = call_value(fleet, &[b"FABRIC.CAPS"])?;
        return Ok(Response::json(200, &json!({ "caps": caps })));
    }
    if path == "/api/tasks" {
        let mut out = json!({});
        embed(&mut out, fleet, "stats", &[b"TASK.STATS"]);
        embed(&mut out, fleet, "queue", &[b"TASK.QUEUE"]);
        embed(&mut out, fleet, "workers", &[b"TASK.WORKERS"]);
        embed(&mut out, fleet, "schedule", &[b"SCHEDULE.LIST"]);
        return Ok(Response::json(200, &out));
    }
    if path == "/api/pubsub" {
        let channels = call_value(fleet, &[b"PUBSUB", b"CHANNELS"])?;
        return Ok(Response::json(200, &json!({ "channels": channels })));
    }
    if path == "/api/journal" {
        return Ok(Response::json(200, &journal(fleet, qs("cursor"))?));
    }
    if path == "/api/records/census" {
        let value =
            serde_json::to_value(census(fleet, MAX_KEYS_PER_NODE)?).unwrap_or_else(|_| json!({}));
        return Ok(Response::json(200, &value));
    }
    if path == "/api/keys" {
        let node = match request.query.get("node") {
            None => None,
            Some(node) => match node.parse::<usize>() {
                Ok(index)
                    if node.bytes().all(|b| b.is_ascii_digit()) && index < fleet.nodes().len() =>
                {
                    Some(index)
                }
                _ => return Ok(err_json(400, "BAD_ARG", "node must identify a seeded node")),
            },
        };
        let pattern = match qs("pattern") {
            "" => "*",
            pattern => pattern,
        };
        if pattern.len() > 256 {
            return Ok(err_json(400, "BAD_ARG", "pattern too long"));
        }
        let listing = browse(fleet, pattern, node, MAX_KEYS_PER_NODE)?;
        return Ok(Response::json(200, &listing.to_json()));
    }
    if path == "/api/key" {
        let name = qs("name");
        if name.is_empty() || name.len() > 512 {
            return Ok(err_json(400, "BAD_ARG", "name required"));
        }
        let mut detail = serde_json::to_value(fetch(fleet, name)).unwrap_or_else(|_| json!({}));
        detail["meta"] = serde_json::to_value(key_meta(fleet, name)).unwrap_or_else(|_| json!({}));
        // Per-record classification/SCI straight from the server (nil when the
        // principal may not see the record — indistinguishable from a miss,
        // no oracle).
        match call_value(fleet, &[b"INTROSPECTION", b"RECORD.META", name.as_bytes()]) {
            Ok(meta) => detail["record_meta"] = meta,
            Err(error) => detail["record_meta_error"] = json!(api_error(&error)),
        }
        return Ok(Response::json(200, &detail));
    }
    let introspection: Option<(Vec<&[u8]>, usize)> = match path {
        "/api/introspection/qkp" => Some((vec![b"INTROSPECTION", b"QKP"], 10)),
        "/api/introspection/bus" => Some((vec![b"INTROSPECTION", b"BUS"], 12)),
        "/api/introspection/crl" => Some((vec![b"INTROSPECTION", b"CRL"], 3)),
        _ => None,
    };
    if let Some((command, expect)) = introspection {
        let vals = call_value(fleet, &command)?;
        let list = vals.is_array();
        let mut out = json!({ "values": if list { vals.clone() } else { Value::Null } });
        if !list || vals.as_array().map(Vec::len) != Some(expect) {
            out["shape_error"] = json!(format!("expected {expect} values"));
        }
        return Ok(Response::json(200, &out));
    }
    if path == "/api/metrics" {
        let mut out = json!({});
        embed(&mut out, fleet, "node", &[b"METRICS.RENDER"]);
        embed(&mut out, fleet, "federation", &[b"FEDERATION", b"METRICS"]);
        return Ok(Response::json(200, &out));
    }
    if path == "/api/actions" {
        return Ok(Response::json(
            200,
            &json!({ "actions": state.registry.schema() }),
        ));
    }
    if path == "/api/log" {
        if state.mode == BridgeMode::Login {
            return Ok(err_json(
                403,
                "NOPERM",
                "the process-wide log is unavailable to principal sessions",
            ));
        }
        let limit = qs("limit");
        let n: usize = if !limit.is_empty() && limit.bytes().all(|b| b.is_ascii_digit()) {
            limit.parse().unwrap_or(300)
        } else {
            300
        };
        return Ok(Response::json(
            200,
            &json!({ "log": state.log_tail(n.clamp(1, 2000)) }),
        ));
    }
    if path == "/api/logout" {
        return Ok(err_json(405, "BAD_METHOD", "POST /api/logout"));
    }
    Ok(err_json(404, "NOT_FOUND", path))
}

fn fed_trust(fleet: &mut SessionFleet) -> Result<Value, BrowserError> {
    let listing = call_value(fleet, &[b"FEDERATION", b"NODE.LIST"])?;
    let Value::Array(trips) = &listing else {
        return Err(BrowserError::WrongReply("FEDERATION NODE.LIST array"));
    };
    let mut details = Vec::new();
    for trip in trips.iter().take(100) {
        let Value::Array(trip) = trip else { continue };
        let Some(uuid) = trip.first() else { continue };
        let mut detail = json!({ "uuid": uuid });
        if let Some(uuid) = uuid.as_str().filter(|uuid| is_hex_dash(uuid, 64)) {
            match call_value(fleet, &[b"FEDERATION", b"NODE.SHOW", uuid.as_bytes()]) {
                Ok(show) => detail["show"] = show,
                Err(error) => detail["show_error"] = json!(api_error(&error)),
            }
        }
        details.push(detail);
    }
    Ok(json!({ "nodes": details, "truncated": trips.len() > 100 }))
}

fn fed_leases(fleet: &mut SessionFleet) -> Result<Value, BrowserError> {
    let listing = browse(fleet, "fedlease:*", None, 50)?;
    let mut leases = Vec::new();
    for entry in listing.keys.iter().take(50) {
        let lease_id = entry
            .key
            .split_once(':')
            .map(|(_, rest)| rest)
            .unwrap_or(entry.key.as_str());
        let mut record = json!({ "key": entry.key, "lease_id": lease_id });
        match call_value(fleet, &[b"FEDERATION", b"LEASE.READ", lease_id.as_bytes()]) {
            Ok(read) => record["read"] = read,
            Err(error) => record["read_error"] = json!(api_error(&error)),
        }
        leases.push(record);
    }
    let node_errors = listing
        .node_errors
        .iter()
        .map(|(node, error)| json!({ "node": node, "error": api_error(error) }))
        .collect::<Vec<_>>();
    Ok(
        json!({ "leases": leases, "truncated": listing.truncated || listing.keys.len() > 50, "node_errors": node_errors }),
    )
}

/// Mark brain journal envelopes (QHBO/QHBD) in a rendered entry so the UI can
/// show magic without claiming to verify (ML-DSA verify stays in the C
/// helpers).
fn annotate_brain(entries: &mut Value) {
    let Value::Array(entries) = entries else {
        return;
    };
    for entry in entries {
        if !entry.is_object() {
            continue;
        }
        let head: String = serde_json::to_string(entry)
            .unwrap_or_default()
            .chars()
            .take(4096)
            .collect();
        let magic = if head.contains("QHBO") {
            Some("QHBO")
        } else if head.contains("QHBD") {
            Some("QHBD")
        } else {
            None
        };
        if let Some(magic) = magic {
            entry["_brain"] = json!({ "magic": magic, "verified": false });
        }
    }
}

fn journal(fleet: &mut SessionFleet, cursor: &str) -> Result<Value, BrowserError> {
    let valid =
        !cursor.is_empty() && cursor.len() <= 20 && cursor.bytes().all(|b| b.is_ascii_digit());
    let cursor = if valid {
        cursor.to_owned()
    } else {
        "0".to_owned()
    };
    let length = call_value(fleet, &[b"FEDERATION", b"EVENT.LENGTH"])?;
    let mut entries = call_value(fleet, &[b"FEDERATION", b"EVENT.REPLAY", cursor.as_bytes()])?;
    annotate_brain(&mut entries);
    Ok(json!({ "length": length, "cursor": cursor, "entries": entries }))
}

// ── static (dashboard build, if present) ───────────────────────────────────

fn static_type(suffix: &str) -> &'static str {
    match suffix {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "woff2" => "font/woff2",
        "map" => "application/json",
        _ => "application/octet-stream",
    }
}

/// Join `rel` under `root`, refusing `..`, absolute and prefix components;
/// symlinks inside the build must not lead outside it. A missing target is
/// returned as-is (the SPA fallback decides).
fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut candidate = root.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(name) => candidate.push(name),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if candidate.exists() {
        let root = root.canonicalize().ok()?;
        let resolved = candidate.canonicalize().ok()?;
        return resolved.starts_with(&root).then_some(resolved);
    }
    Some(candidate)
}

fn studio_path(path: &str) -> bool {
    path == "/studio" || path.starts_with("/studio/")
}

/// Studio is a separate SPA rooted in `dist/studio`, never a dashboard fallback.
fn studio_target(dist: &Path, path: &str) -> Result<PathBuf, u16> {
    let studio = safe_join(dist, "studio").ok_or(403u16)?;
    if !studio.is_dir() {
        return Err(404);
    }
    let rel = path.strip_prefix("/studio/").unwrap_or("");
    // Validate even document routes before selecting the index.
    safe_join(&studio, rel).ok_or(403u16)?;
    let file = if rel.starts_with("assets/") {
        rel
    } else if rel.is_empty()
        || rel == "index.html"
        || (rel != "assets" && (rel.ends_with('/') || Path::new(rel).extension().is_none()))
    {
        "index.html"
    } else {
        return Err(404);
    };
    let target = safe_join(&studio, file).ok_or(403u16)?;
    target.is_file().then_some(target).ok_or(404)
}

const MAX_ASSET_BYTES: u64 = 4 * 1024 * 1024;

/// Open relative to the selected UI directory, not through a re-resolved path.
/// RESOLVE_BENEATH forbids a symlink swap from escaping that directory.
fn read_static_asset(dist: &Path, target: &Path) -> Result<Vec<u8>, u16> {
    let root = std::fs::File::open(dist).map_err(|_| 404u16)?;
    let root_path = dist.canonicalize().map_err(|_| 404u16)?;
    let relative = target.strip_prefix(root_path).map_err(|_| 403u16)?;
    let name = CString::new(relative.as_os_str().as_bytes()).map_err(|_| 403u16)?;
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: 0x08, // Linux RESOLVE_BENEATH
    };
    // SAFETY: the directory descriptor, NUL-terminated path and open_how stay live
    // throughout the syscall; a successful result is a newly owned descriptor.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return Err(
            if matches!(error.raw_os_error(), Some(libc::EXDEV | libc::ELOOP)) {
                403
            } else {
                404
            },
        );
    }
    // SAFETY: openat2 returned a new, valid descriptor owned by this File.
    let file = unsafe { std::fs::File::from_raw_fd(fd as i32) };
    let mut body = Vec::new();
    file.take(MAX_ASSET_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|_| 502u16)?;
    if body.len() as u64 > MAX_ASSET_BYTES {
        return Err(502);
    }
    Ok(body)
}

fn serve_static(state: &Arc<State>, path: &str) -> Response {
    let dist = &state.dashboard_dist;
    if studio_path(path) && !dist.is_dir() {
        return err_json(404, "NOT_FOUND", "");
    }
    if !dist.is_dir() {
        return Response::json(
            200,
            &json!({
                "app": "qihse-browser",
                "hint": "API is live; build the UI with (cd dashboard && npm ci && npm run build), or use vite dev with the /api proxy",
            }),
        );
    }
    let target = if studio_path(path) {
        match studio_target(dist, path) {
            Ok(target) => target,
            Err(403) => return err_json(403, "FORBIDDEN", ""),
            Err(_) => return err_json(404, "NOT_FOUND", ""),
        }
    } else {
        let rel = if path == "/" {
            "index.html"
        } else {
            path.trim_start_matches('/')
        };
        let Some(target) = safe_join(dist, rel) else {
            return err_json(403, "FORBIDDEN", "");
        };
        if target.is_file() {
            target
        } else {
            let Some(index) = safe_join(dist, "index.html") else {
                return err_json(403, "FORBIDDEN", "");
            };
            index
        }
    };
    let body = match read_static_asset(dist, &target) {
        Ok(body) => body,
        Err(403) => return err_json(403, "FORBIDDEN", ""),
        Err(502) => return err_json(502, "BRIDGE_CLIENT", "asset exceeds 4 MiB"),
        Err(_) => return err_json(404, "NOT_FOUND", ""),
    };
    let ctype = static_type(target.extension().and_then(|e| e.to_str()).unwrap_or(""));
    Response {
        status: 200,
        content_type: ctype.to_owned(),
        body,
        extra_headers: Vec::new(),
    }
}

/// Serve a selected built UI from the same loopback origin as the v1 API.
/// The v1 service never serves an unbounded file or the legacy API.
fn serve_v1_static(state: &Arc<State>, path: &str) -> Response {
    let dist = &state.dashboard_dist;
    if !dist.is_dir() {
        return V1Failure::new(404, "NOT_FOUND", "UI build unavailable").response();
    }
    let target = if studio_path(path) {
        match studio_target(dist, path) {
            Ok(target) => target,
            Err(403) => return V1Failure::new(403, "NOPERM", "invalid asset path").response(),
            Err(_) => return V1Failure::new(404, "NOT_FOUND", "asset unavailable").response(),
        }
    } else {
        let rel = if path == "/" {
            "index.html"
        } else {
            path.trim_start_matches('/')
        };
        let Some(target) = safe_join(dist, rel) else {
            return V1Failure::new(403, "NOPERM", "invalid asset path").response();
        };
        if target.is_file() {
            target
        } else {
            let Some(index) = safe_join(dist, "index.html") else {
                return V1Failure::new(403, "NOPERM", "invalid UI index").response();
            };
            index
        }
    };
    let body = match read_static_asset(dist, &target) {
        Ok(body) => body,
        Err(403) => return V1Failure::new(403, "NOPERM", "invalid asset path").response(),
        Err(502) => return V1Failure::new(502, "BRIDGE_CLIENT", "asset exceeds 4 MiB").response(),
        Err(_) => return V1Failure::new(404, "NOT_FOUND", "asset unavailable").response(),
    };
    let ctype = static_type(
        target
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or(""),
    );
    Response {
        status: 200,
        content_type: ctype.into(),
        body,
        extra_headers: Vec::new(),
    }
}

// ── POST ───────────────────────────────────────────────────────────────────

enum PostError {
    WebAuthn(WebAuthnError),
    Action(ActionError),
    Controller(BrowserError),
}

impl From<WebAuthnError> for PostError {
    fn from(error: WebAuthnError) -> Self {
        Self::WebAuthn(error)
    }
}

impl From<ActionError> for PostError {
    fn from(error: ActionError) -> Self {
        Self::Action(error)
    }
}

impl From<BrowserError> for PostError {
    fn from(error: BrowserError) -> Self {
        Self::Controller(error)
    }
}

fn route_post(state: &Arc<State>, peer: IpAddr, request: &Request) -> Response {
    let path = request.path.as_str();
    if path == "/api/login/password" {
        if state.mode == BridgeMode::Operator {
            return err_json(
                403,
                "LOGIN_DISABLED",
                "bridge runs in operator-context mode — the web UI has no password login; restart with --require-login for per-principal login",
            );
        }
        return login_password(state, peer, request);
    }
    let session = if state.mode == BridgeMode::Operator {
        None
    } else {
        let Some(session) = state.get_session(request) else {
            return err_json(401, "NOAUTH", "no session; log in first");
        };
        if !csrf_ok(request, &session.csrf) {
            return err_json(403, "CSRF", "missing or wrong X-QIHSE-CSRF");
        }
        Some(session)
    };
    match route_post_api(state, request, session.as_ref(), false) {
        Ok(response) => response,
        Err(PostError::WebAuthn(error)) => err_json(403, error.code, &error.message),
        Err(PostError::Action(error)) => err_json(400, error.code, &error.message),
        Err(PostError::Controller(error)) => error_200(&error),
    }
}

/// `session = None` is operator-context scope (FIDO only, no password surface).
fn route_post_api(
    state: &Arc<State>,
    request: &Request,
    session: Option<&SessionHandle>,
    v1: bool,
) -> Result<Response, PostError> {
    match request.path.as_str() {
        "/api/logout" => {
            if let Some(session) = session {
                state.drop_session(&session.sid);
            }
            Ok(ok_true())
        }
        "/api/webauthn/begin" => webauthn_begin(state, request, session, v1),
        "/api/webauthn/complete" => webauthn_complete(state, request, session),
        "/api/action" => dispatch_action(state, request, session, v1),
        // Explicit non-goal: no arbitrary command surface.
        "/api/keys/delete" | "/api/exec" => {
            Ok(err_json(403, "NOPERM", "the bridge is not a command proxy"))
        }
        path => Ok(err_json(404, "NOT_FOUND", path)),
    }
}

fn scope(session: Option<&SessionHandle>) -> (String, String) {
    match session {
        Some(session) => (session.sid.clone(), session.username.clone()),
        None => (OPERATOR_SESSION.to_owned(), OPERATOR_PRINCIPAL.to_owned()),
    }
}

fn webauthn_begin(
    state: &Arc<State>,
    request: &Request,
    session: Option<&SessionHandle>,
    v1: bool,
) -> Result<Response, PostError> {
    let body = read_json(request).unwrap_or_else(|| json!({}));
    let purpose = str_field(&body, "purpose").to_owned();
    let (scope_id, username) = scope(session);
    let mut options = match purpose.as_str() {
        "login" if session.is_some() => {
            let session = session.expect("checked above");
            if !session.awaiting_2fa {
                return Ok(err_json(400, "BAD_STATE", "already authenticated"));
            }
            let store = lock(&state.cred_store);
            let mut rp = lock(&state.rp);
            rp.begin_login(&store, &session.username, &session.sid)?
        }
        "action" => {
            if session.is_some_and(|session| !session.require_2fa()) {
                return Ok(sf_blocked());
            }
            let fleet = state.fleet_for(session);
            let args = action_args(
                body.get("args"),
                !v1 && str_field(&body, "action") == "fed_state",
            )?;
            let canonical = {
                let fleet = lock(&fleet);
                state
                    .registry
                    .prepare(&*fleet, str_field(&body, "action"), &args)?
                    .canonical
            };
            let mut rp = lock(&state.rp);
            let mut options = rp.begin_action(&username, &scope_id, &canonical)?;
            options["bound_command"] = json!(canonical);
            options
        }
        "enroll" => {
            if session.is_some_and(|session| !session.require_2fa()) {
                return Ok(sf_blocked());
            }
            if session.is_none() && !lock(&state.cred_store).is_empty() {
                return Ok(err_json(
                    403,
                    "ALREADY_ENROLLED",
                    "a credential is already enrolled; re-enrollment needs a touch-confirmed session (--require-login mode) or a fresh credentials file",
                ));
            }
            let mut rp = lock(&state.rp);
            rp.begin_enroll(&username, &scope_id)?
        }
        _ => {
            return Ok(err_json(
                400,
                "BAD_ARG",
                if session.is_some() {
                    "purpose must be login|action|enroll"
                } else {
                    "purpose must be action|enroll"
                },
            ))
        }
    };
    options["purpose"] = json!(purpose);
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    lock(&state.last_challenge).insert(
        (scope_id, purpose),
        (challenge, unix_now() + LAST_CHALLENGE_TTL_S),
    );
    Ok(Response::json(200, &options))
}

fn webauthn_complete(
    state: &Arc<State>,
    request: &Request,
    session: Option<&SessionHandle>,
) -> Result<Response, PostError> {
    let body = read_json(request).unwrap_or_else(|| json!({}));
    let purpose = str_field(&body, "purpose").to_owned();
    // The browser cannot read the challenge back out of the credential; bind
    // the assertion to the last challenge issued for this scope+purpose.
    let mut credential = object_field(&body, "credential")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if str_field(&credential, "_challenge").is_empty() {
        let scope_id = scope(session).0;
        let challenge = state.pop_pending_challenge(&scope_id, &purpose);
        credential["_challenge"] = json!(challenge);
    }
    let (scope_id, username) = scope(session);
    match purpose.as_str() {
        "login" if session.is_some() => {
            let session = session.expect("checked above");
            if !session.awaiting_2fa {
                return Ok(err_json(400, "BAD_STATE", "already authenticated"));
            }
            {
                let mut store = lock(&state.cred_store);
                let mut rp = lock(&state.rp);
                rp.verify_login(&mut store, &session.username, &session.sid, &credential)?;
            }
            let completed_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
                .filter(|ms| *ms > 0)
                .ok_or_else(|| WebAuthnError {
                    code: "CLOCK",
                    message: "factor completion clock unavailable".into(),
                })?;
            let mut sessions = lock(&state.sessions);
            let Some(live) = sessions.get_mut(&session.sid) else {
                return Ok(err_json(401, "NOAUTH", "session expired or revoked"));
            };
            if !same_live_session(live, session)
                || live.factor != 1
                || !live.awaiting_2fa
                || live.factor_completed_ms.is_some()
            {
                return Ok(err_json(401, "NOAUTH", "session expired or revoked"));
            }
            live.factor_completed_ms = Some(completed_ms);
            live.awaiting_2fa = false;
            live.factor = 2;
            drop(sessions);
            state.log(
                "action",
                format!("LOGIN 2FA ok principal={}", session.username),
            );
            Ok(Response::json(200, &json!({ "ok": true, "factor": 2 })))
        }
        "action" => {
            if session.is_some_and(|session| !session.require_2fa()) {
                return Ok(sf_blocked());
            }
            let canonical = str_field(&body, "command").to_owned();
            {
                let mut store = lock(&state.cred_store);
                let mut rp = lock(&state.rp);
                rp.verify_action(&mut store, &username, &scope_id, &canonical, &credential)?;
            }
            let token = token_urlsafe(24)?;
            if session.is_none() {
                state.log(
                    "action",
                    format!("TOUCH-CONFIRM (operator context) cmd={canonical:?}"),
                );
            }
            if !state.action_token_insert(session, token.clone(), canonical.clone()) {
                return Ok(err_json(401, "NOAUTH", "session expired or revoked"));
            }
            Ok(Response::json(
                200,
                &json!({ "ok": true, "dispatch_token": token, "command": canonical }),
            ))
        }
        "enroll" => {
            if session.is_some_and(|session| !session.require_2fa()) {
                return Ok(sf_blocked());
            }
            // Self-enroll, or the system principal enrolling for another user.
            let target = match session {
                Some(session) => {
                    let target = str_field(&body, "username");
                    let target = if target.is_empty() {
                        session.username.clone()
                    } else {
                        target.to_owned()
                    };
                    if target != session.username {
                        let mut fleet = lock(&session.fleet);
                        if !is_system_principal(&mut fleet) {
                            return Ok(err_json(
                                403,
                                "NOPERM",
                                "only the system principal may enroll credentials for another user",
                            ));
                        }
                    }
                    target
                }
                None => username.clone(),
            };
            // The challenge was issued for the session's user; the credential
            // is stored under the target.
            let mut credential_record = {
                let mut rp = lock(&state.rp);
                rp.verify_enroll(&username, &scope_id, &credential)?
            };
            credential_record.username = target.clone();
            let credential_id = credential_record.credential_id.clone();
            let aaguid = credential_record.aaguid.clone();
            let sessions = session.map(|_| lock(&state.sessions));
            if let (Some(handle), Some(sessions)) = (session, sessions.as_ref()) {
                let Some(live) = sessions.get(&handle.sid) else {
                    return Ok(err_json(401, "NOAUTH", "session expired or revoked"));
                };
                if !same_live_session(live, handle) || live.factor < 2 || live.awaiting_2fa {
                    return Ok(err_json(401, "NOAUTH", "session expired or revoked"));
                }
            }
            lock(&state.cred_store).put(credential_record)?;
            drop(sessions);
            state.log(
                "action",
                match session {
                    Some(_) => format!("ENROLL principal={username} for={target} aaguid={aaguid}"),
                    None => format!(
                        "ENROLL (operator context, first key) aaguid={aaguid} — logged loudly"
                    ),
                },
            );
            Ok(Response::json(
                200,
                &json!({ "ok": true, "credential_id": credential_id }),
            ))
        }
        _ => Ok(err_json(
            400,
            "BAD_ARG",
            if session.is_some() {
                "purpose must be login|action|enroll"
            } else {
                "purpose must be action|enroll"
            },
        )),
    }
}

fn dispatch_action(
    state: &Arc<State>,
    request: &Request,
    session: Option<&SessionHandle>,
    v1: bool,
) -> Result<Response, PostError> {
    if session.is_some_and(|session| !session.require_2fa()) {
        return Ok(sf_blocked());
    }
    let Some(body) = read_json(request) else {
        return Ok(err_json(400, "BAD_REQUEST", "JSON body required"));
    };
    let action_name = str_field(&body, "action").to_owned();
    let args = action_args(body.get("args"), !v1 && action_name == "fed_state")?;
    let token = str_field(&body, "dispatch_token").to_owned();
    let (scope_id, username) = scope(session);
    let Some(canonical_bound) = state.action_token_peek(session, &token) else {
        return Ok(err_json(
            403,
            "NO_DISPATCH_TOKEN",
            if session.is_some() {
                "missing or expired dispatch token (touch confirm again)"
            } else {
                "missing or expired dispatch token — touch the key (Prepare) again"
            },
        ));
    };
    let fleet = state.fleet_for(session);
    let canonical_now = {
        let fleet = lock(&fleet);
        state
            .registry
            .prepare(&*fleet, &action_name, &args)?
            .canonical
    };
    if canonical_bound != canonical_now {
        return Ok(err_json(
            403,
            "COMMAND_MISMATCH",
            "dispatch does not match the confirmed command",
        ));
    }
    if state.action_token_take(session, &token).as_deref() != Some(canonical_now.as_str()) {
        return Ok(err_json(
            403,
            "NO_DISPATCH_TOKEN",
            "missing or expired dispatch token",
        ));
    }
    // Optional second signal: re-verify the same assertion binding.
    if let Some(credential) =
        object_field(&body, "credential").filter(|c| c.as_object().is_some_and(|o| !o.is_empty()))
    {
        let mut store = lock(&state.cred_store);
        let mut rp = lock(&state.rp);
        rp.verify_action(&mut store, &username, &scope_id, &canonical_now, credential)?;
    }
    let result = {
        let mut fleet = lock(&fleet);
        let logger = Arc::clone(state);
        state
            .registry
            .dispatch(&mut *fleet, &action_name, &args, move |line| {
                logger.log("action", line)
            })?
    };
    Ok(Response::json(
        200,
        &serde_json::to_value(result).unwrap_or_else(|_| json!({})),
    ))
}

// ── principal-bound v1 mutations ──────────────────────────────────────────

fn v1_auth_dto(request: &Request) -> Result<(), Response> {
    let Some(body) = read_json(request) else {
        return Err(V1Failure::new(400, "BAD_REQUEST", "JSON object required").response());
    };
    let purpose = str_field(&body, "purpose");
    let fields: &[&str] = match request.path.as_str() {
        "/api/v1/login/password" => &["username", "password"],
        "/api/v1/logout" => &[],
        "/api/v1/action" => &["action", "args", "dispatch_token"],
        "/api/v1/webauthn/begin" if purpose == "login" => &["purpose"],
        "/api/v1/webauthn/begin" if purpose == "action" => &["purpose", "action", "args"],
        "/api/v1/webauthn/complete" if purpose == "login" => &["purpose", "credential"],
        "/api/v1/webauthn/complete" if purpose == "action" => &["purpose", "command", "credential"],
        _ => return Ok(()),
    };
    if body
        .as_object()
        .is_some_and(|map| map.keys().any(|key| !fields.contains(&key.as_str())))
    {
        return Err(
            V1Failure::new(400, "BAD_REQUEST", "unexpected v1 authentication field").response(),
        );
    }
    match request.path.as_str() {
        "/api/v1/login/password"
            if !body["username"].is_string() || !body["password"].is_string() =>
        {
            Err(V1Failure::new(400, "BAD_REQUEST", "username/password malformed").response())
        }
        "/api/v1/webauthn/begin"
            if purpose == "action"
                && (!body["action"].is_string() || !body["args"].is_object()) =>
        {
            Err(V1Failure::new(400, "BAD_ARG", "action and args required").response())
        }
        "/api/v1/webauthn/complete"
            if !body["credential"].is_object()
                || (purpose == "action"
                    && !body["command"]
                        .as_str()
                        .is_some_and(|command| !command.is_empty())) =>
        {
            Err(
                V1Failure::new(400, "BAD_REQUEST", "credential and bound command required")
                    .response(),
            )
        }
        "/api/v1/action" if !body["args"].is_object() => {
            Err(V1Failure::new(400, "BAD_ARG", "args must be an object").response())
        }
        "/api/v1/action"
            if !body["action"].is_string()
                || !body["dispatch_token"]
                    .as_str()
                    .is_some_and(|token| !token.is_empty()) =>
        {
            Err(
                V1Failure::new(400, "BAD_REQUEST", "action and dispatch token malformed")
                    .response(),
            )
        }
        _ => Ok(()),
    }
}

fn v1_action_request(request: &Request) -> Result<(), Response> {
    let Some(body) = read_json(request) else {
        return Err(
            super::contract::V1Failure::new(400, "BAD_REQUEST", "JSON object required").response(),
        );
    };
    let name = str_field(&body, "action");
    // The v1 surface is deliberately narrower than the legacy/operator registry.
    // In particular, extra actions and slot movement are not v1 capabilities.
    if !matches!(
        name,
        "trust_set"
            | "lease_release"
            | "lease_renew"
            | "fed_state"
            | "node_approve"
            | "node_revoke"
            | "ns_register"
            | "ns_unregister"
            | "bgsave"
    ) {
        return Err(super::contract::V1Failure::new(
            403,
            "NOPERM",
            "action is not in the v1 allowlist",
        )
        .response());
    }
    if let Some(args) = body.get("args") {
        let Some(args) = args.as_object() else {
            return Err(
                super::contract::V1Failure::new(400, "BAD_ARG", "args must be an object")
                    .response(),
            );
        };
        if name == "fed_state"
            && args.get("state").is_some_and(|state| {
                !matches!(
                    state.as_str(),
                    Some(
                        "connected"
                            | "degraded"
                            | "fenced"
                            | "isolated"
                            | "maintenance"
                            | "recovering"
                    )
                )
            })
        {
            return Err(super::contract::V1Failure::new(
                400,
                "BAD_ARG",
                "state must be a lowercase federation state",
            )
            .response());
        }
        let registry = ActionRegistry::builtins();
        let schema = registry.get(name).expect("v1 action is a built-in");
        if args.iter().any(|(key, value)| {
            !schema
                .arg_schema
                .iter()
                .any(|field| str_field(field, "name") == key)
                || (!matches!(value, Value::String(_) | Value::Bool(_))
                    && !(value.is_number() && value.as_i64().is_some()))
        }) {
            return Err(super::contract::V1Failure::new(
                400,
                "BAD_ARG",
                "unknown or invalid action argument",
            )
            .response());
        }
    }
    Ok(())
}

/// B1 routes only v1 POST here; the legacy router must not rewrite v1 paths.
/// The login is per-principal, and every mutation requires the exact browser
/// origin before the session CSRF and touch-confirmed command checks.
pub(super) fn route_v1_post(state: &Arc<State>, peer: IpAddr, request: &Request) -> Response {
    use super::contract::V1Failure;
    if state.mode != BridgeMode::Login {
        return V1Failure::new(403, "NOPERM", "v1 requires per-principal login mode").response();
    }
    let host = format!("127.0.0.1:{}", state.port);
    let local = format!("localhost:{}", state.port);
    let ipv6 = format!("[::1]:{}", state.port);
    let hosts: Vec<_> = request
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("host"))
        .collect();
    let origins: Vec<_> = request
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("origin"))
        .collect();
    if hosts.len() != 1
        || origins.len() != 1
        || ![host.as_str(), local.as_str(), ipv6.as_str()].contains(&hosts[0].1.as_str())
        || origins[0].1 != format!("http://{}", hosts[0].1)
    {
        return V1Failure::new(403, "ORIGIN", "same-origin HTTP POST required").response();
    }
    if request.path == "/api/v1/login/password" {
        if let Err(error) = v1_auth_dto(request) {
            return error;
        }
        let mut response = login_password(state, peer, request);
        if response.status == 503
            && serde_json::from_slice::<Value>(&response.body)
                .ok()
                .is_some_and(|body| body["error_class"] == "DOWN")
        {
            response.status = 502;
        }
        return response;
    }
    let Some(session) = state.get_session(request) else {
        return V1Failure::new(401, "NOAUTH", "no session; log in first").response();
    };
    if !csrf_ok(request, &session.csrf) {
        return V1Failure::new(403, "CSRF", "missing or wrong X-QIHSE-CSRF").response();
    }
    let legacy_path = match request.path.as_str() {
        "/api/v1/logout" => "/api/logout",
        "/api/v1/webauthn/begin" => "/api/webauthn/begin",
        "/api/v1/webauthn/complete" => "/api/webauthn/complete",
        "/api/v1/action" => "/api/action",
        "/api/v1/vector/search" | "/api/v1/cluster/moveslots" => {
            return V1Failure::new(
                501,
                "UNSUPPORTED",
                "no authorized principal-bound mutation exists",
            )
            .response();
        }
        _ => return V1Failure::new(404, "NOT_FOUND", "unknown v1 mutation").response(),
    };
    let action_ceremony = legacy_path.starts_with("/api/webauthn/")
        && read_json(request).is_some_and(|body| str_field(&body, "purpose") == "action");
    if legacy_path == "/api/action" || (legacy_path == "/api/webauthn/begin" && action_ceremony) {
        if let Err(error) = v1_action_request(request) {
            return error;
        }
    }
    if !session.require_2fa() && (legacy_path == "/api/action" || action_ceremony) {
        return sf_blocked();
    }
    if let Err(error) = v1_auth_dto(request) {
        return error;
    }
    if legacy_path.starts_with("/api/webauthn/") {
        let Some(body) = read_json(request) else {
            return V1Failure::new(400, "BAD_REQUEST", "JSON object required").response();
        };
        if !matches!(str_field(&body, "purpose"), "login" | "action") {
            return V1Failure::new(
                403,
                "NOPERM",
                "only login and action ceremonies are available",
            )
            .response();
        }
    }
    let normalized = Request {
        method: request.method.clone(),
        path: legacy_path.into(),
        query: request.query.clone(),
        raw_query: request.raw_query.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
        keep_alive: request.keep_alive,
    };
    match route_post_api(state, &normalized, Some(&session), true) {
        Ok(response) if legacy_path == "/api/action" && response.status == 200 => {
            let Ok(result) = serde_json::from_slice::<Value>(&response.body) else {
                return V1Failure::new(502, "BRIDGE_CLIENT", "invalid action reply").response();
            };
            if let Some(error) = result.get("error").filter(|error| !error.is_null()) {
                return v1_action_failure(error);
            }
            response
        }
        Ok(response) => response,
        Err(PostError::WebAuthn(error)) => {
            V1Failure::new(403, error.code, error.message).response()
        }
        Err(PostError::Action(error)) => V1Failure::new(400, error.code, error.message).response(),
        Err(PostError::Controller(error)) => super::contract::v1_failure(&error).response(),
    }
}

fn v1_action_failure(error: &Value) -> Response {
    let class = str_field(error, "error_class");
    if class == "UNREACHABLE" {
        return V1Failure::new(
            502,
            "ACTION_OUTCOME_UNKNOWN",
            "mutation may have reached the server; do not retry automatically",
        )
        .response();
    }
    let status = match class {
        "NOAUTH" => 401,
        "NOPERM" => 403,
        _ => 502,
    };
    V1Failure::new(status, class, str_field(error, "message")).response()
}

// ── login ──────────────────────────────────────────────────────────────────

fn login_password(state: &Arc<State>, peer: IpAddr, request: &Request) -> Response {
    let ip = peer.to_string();
    if state.login_blocked(&ip) {
        state.log("auth", format!("login rate-limited from {ip}"));
        return err_json(429, "RATE_LIMITED", "too many failed logins; wait 60s");
    }
    let Some(body) = read_json(request) else {
        return err_json(400, "BAD_REQUEST", "JSON body required");
    };
    let username = str_field(&body, "username").to_owned();
    let password = str_field(&body, "password").to_owned();
    let malformed = username.is_empty()
        || username.chars().count() > 64
        || password.chars().count() > 256
        || body
            .get("username")
            .map(|v| !v.is_string())
            .unwrap_or(false)
        || body
            .get("password")
            .map(|v| !v.is_string())
            .unwrap_or(false);
    if malformed {
        state.note_login_failure(&ip);
        return err_json(400, "BAD_REQUEST", "username/password malformed");
    }

    // Bound the KDF fan-out: at most LOGIN_SLOTS concurrent AUTH exchanges.
    let _login_permit = state.login_slots.acquire();
    let login = SessionFleet::new(state.seeds.clone(), username.clone(), password)
        .map(|fleet| {
            fleet
                .with_timeout(state.timeout_ms)
                .with_qkp(state.qkp.clone())
        })
        .and_then(|mut fleet| fleet.connect_seed().map(|_| fleet));

    let fleet = match login {
        Ok(fleet) => fleet,
        Err(BrowserError::Server { .. }) | Err(BrowserError::BadArg(_)) => {
            // Credentials are cluster-wide; a refusal is final.
            state.note_login_failure(&ip);
            state.log(
                "auth",
                format!("login refused principal={username} bad-credentials"),
            );
            return err_json(401, "NOAUTH", "bad credentials");
        }
        Err(error) => {
            return err_json(503, "DOWN", &format!("no seed node reachable: {error}"));
        }
    };

    // Fail-closed second factor: no credential → refuse (unless the explicit
    // break-glass flag is set on the command line).
    let enrolled_for_user = lock(&state.cred_store).for_username(&username).len();
    if state.require_webauthn && enrolled_for_user == 0 {
        drop(fleet);
        state.log(
            "action",
            format!("LOGIN refused principal={username} reason=no_enrolled_credential"),
        );
        return err_json(
            403,
            "NO_CREDENTIAL",
            "no WebAuthn credential enrolled for this user; enroll first or restart with --allow-password-only",
        );
    }
    let (sid, csrf) = match state.install_session(username.clone(), fleet) {
        Ok(session) => session,
        Err(error) if error.code == "BUSY" => return err_json(503, "BUSY", &error.message),
        Err(_) => return err_json(500, "ENTROPY", "could not mint session identifiers"),
    };
    let (header, value) = cookie_header(&sid);
    if enrolled_for_user == 0 {
        state.update_session(&sid, |session| {
            session.awaiting_2fa = false;
            session.factor = 1;
        });
        state.log(
            "action",
            format!("LOGIN single-factor (break-glass) principal={username}"),
        );
        return Response::json(200, &json!({ "status": "ok", "factor": 1, "csrf": csrf }))
            .with_header(&header, value);
    }
    // Single-factor logins for users without a credential (break-glass) or
    // two-step ceremony when one exists; `status` tells the UI which.
    state.log(
        "auth",
        format!("password ok principal={username}; awaiting FIDO factor"),
    );
    Response::json(200, &json!({ "status": "webauthn_required", "csrf": csrf }))
        .with_header(&header, value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panicking_handler_still_returns_its_permit() {
        let semaphore = Arc::new(Semaphore::new(1));
        assert!(semaphore.try_acquire().is_some(), "one holder admitted");
        // (that temporary permit is dropped: the slot is free again)
        let holder = Arc::clone(&semaphore);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _permit = holder.acquire();
            panic!("handler failure");
        }));
        assert!(panicked.is_err());
        let leaked = semaphore.try_acquire();
        assert!(leaked.is_some(), "the permit leaked through the panic");
        assert!(
            semaphore.try_acquire().is_none(),
            "a one-permit semaphore admits one holder"
        );
        drop(leaked);
    }

    #[test]
    fn a_contended_semaphore_queues_briefly_then_gives_up() {
        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.try_acquire().expect("free slot");
        let started = Instant::now();
        assert!(
            semaphore
                .acquire_within(Duration::from_millis(80))
                .is_none(),
            "held slot is not granted"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "the caller waited its bound"
        );
        // A queued waiter is granted the slot as soon as it is released.
        let waiter = {
            let semaphore = Arc::clone(&semaphore);
            thread::spawn(move || semaphore.acquire_within(Duration::from_secs(5)).is_some())
        };
        thread::sleep(Duration::from_millis(50));
        drop(held);
        assert!(
            waiter.join().expect("waiter thread"),
            "the released slot reached the queued waiter"
        );
        assert!(
            ACCEPT_WAIT > KEEP_ALIVE_IDLE,
            "an idle connection frees a slot before the accept queue gives up"
        );
    }

    pub(super) fn test_config() -> BridgeConfig {
        BridgeConfig {
            seeds: vec![NodeSpec::parse("127.0.0.1:1").expect("seed")],
            thermal_nodes: vec![],
            port: 0,
            bind: "127.0.0.1".into(),
            require_webauthn: true,
            allow_password_only: false,
            credentials_path: std::env::temp_dir()
                .join(format!("qihse-browser-sweep-{}.json", std::process::id())),
            mode: BridgeMode::Operator,
            operator_password: Some("op".into()),
            extra_actions: None,
            dashboard_dist: "dashboard/dist".into(),
            rp_id: "localhost".into(),
            timeout_ms: 1_000,
            qkp: None,
        }
    }

    #[test]
    fn auth_context_requires_live_factor_complete_sid_and_original_principal() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let state = Bridge::bind(config).unwrap().state;
        let fleet =
            SessionFleet::new(state.seeds.clone(), "analyst".into(), "password".into()).unwrap();
        let (sid, _) = state.install_session("analyst".into(), fleet).unwrap();
        assert_eq!(lock(&state.sessions)[&sid].factor_completed_ms, None);
        assert!(state.verified_auth_context("unknown", 0).is_err());
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "password alone is not a factor"
        );
        state.update_session(&sid, |session| {
            session.awaiting_2fa = false;
            session.factor = 2;
            session.username = "other".into();
        });
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "not the authenticated principal"
        );
        state.update_session(&sid, |session| session.username = "analyst".into());
        assert_eq!(lock(&state.sessions)[&sid].factor_completed_ms, None);
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "factor flag without a verified ceremony has no completion time"
        );
        state.update_session(&sid, |session| session.factor_completed_ms = Some(1));
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "no login socket is not proof"
        );
        state.update_session(&sid, |session| {
            session.last_seen -= IDLE_TIMEOUT_S as f64 + 1.0
        });
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "idle SID is not live"
        );
        state.drop_session(&sid);
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "logout invalidates SID"
        );
        let mut bypass = test_config();
        bypass.mode = BridgeMode::Login;
        bypass.operator_password = None;
        bypass.allow_password_only = true;
        let state = Bridge::bind(bypass).unwrap().state;
        let fleet =
            SessionFleet::new(state.seeds.clone(), "analyst".into(), "password".into()).unwrap();
        let (sid, _) = state.install_session("analyst".into(), fleet).unwrap();
        state.update_session(&sid, |session| {
            session.awaiting_2fa = false;
            session.factor = 2;
        });
        assert!(
            state.verified_auth_context(&sid, 0).is_err(),
            "password-only bridge cannot verify factor"
        );
    }

    #[test]
    fn v2_requires_session_factor_and_rejects_unproven_reads() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind_v1(config).unwrap();
        let request = |path: &str, cookie: Option<&str>| Request {
            method: "GET".into(),
            path: path.into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: std::iter::once(("Host".into(), format!("127.0.0.1:{}", bridge.state.port)))
                .chain(cookie.map(|id| ("Cookie".into(), format!("qihse_browse={id}"))))
                .collect(),
            body: vec![],
            keep_alive: false,
        };
        assert_eq!(
            route_v2_get(&bridge.state, &request("/api/v2/whoami", None)).status,
            401
        );
        let fleet =
            SessionFleet::new(bridge.state.seeds.clone(), "low".into(), "pw".into()).unwrap();
        let (sid, _) = bridge.state.install_session("low".into(), fleet).unwrap();
        assert_eq!(
            route_v2_get(&bridge.state, &request("/api/v2/whoami", Some(&sid))).status,
            401
        );
        bridge.state.update_session(&sid, |session| {
            session.awaiting_2fa = false;
            session.factor = 2;
        });
        let reply = route_v2_get(&bridge.state, &request("/api/v2/whoami", Some(&sid)));
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(body["data"]["username"], "low");
        assert_eq!(body["coverage"]["state"], "complete");
        let mut forged = request("/api/v2/whoami", Some(&sid));
        forged.headers[0].1 = "attacker.invalid".into();
        let denied = route_v2_get(&bridge.state, &forged);
        assert_eq!(denied.status, 403);
        assert_eq!(
            serde_json::from_slice::<Value>(&denied.body).unwrap()["error_class"],
            "ORIGIN"
        );
        forged.headers.clear();
        assert_eq!(route_v2_get(&bridge.state, &forged).status, 403);
        assert_eq!(
            route_v2_get(&bridge.state, &request("/api/v2/keys", Some(&sid))).status,
            400
        );
        // No daemon adapter exists: guessed direct-ID and link routes remain closed.
        for path in [
            "/api/v2/directeye/records/id",
            "/api/v2/directeye/records/id/links",
        ] {
            assert_eq!(
                route_v2_get(&bridge.state, &request(path, None)).status,
                401
            );
            assert_eq!(
                route_v2_get(&bridge.state, &request(path, Some(&sid))).status,
                404
            );
        }
        for path in ["/api/v2/fabric", "/api/v2/pubsub"] {
            assert_eq!(
                route_v2_get(&bridge.state, &request(path, None)).status,
                401
            );
            let refused = route_v2_get(&bridge.state, &request(path, Some(&sid)));
            let body: Value = serde_json::from_slice(&refused.body).unwrap();
            assert_eq!(refused.status, 501);
            assert_eq!(body["error_class"], "UNSUPPORTED");
            assert!(body.get("data").is_none());
        }
        assert_eq!(
            route_v2_get(&bridge.state, &request("/api/v2/unknown", Some(&sid))).status,
            404
        );
        let mut legacy_config = test_config();
        legacy_config.mode = BridgeMode::Login;
        legacy_config.operator_password = None;
        let legacy = Bridge::bind(legacy_config).unwrap();
        assert_eq!(
            route_get(
                &legacy.state,
                "127.0.0.1".parse().unwrap(),
                &request("/api/v2/whoami", None)
            )
            .status,
            404
        );
    }

    #[test]
    fn v1_listener_is_login_only_and_never_exposes_legacy_routes() {
        let mut config = test_config();
        assert!(
            Bridge::bind_v1(config.clone()).is_err(),
            "operator mode cannot serve v1"
        );
        config.mode = BridgeMode::Login;
        assert!(
            Bridge::bind_v1(config.clone()).is_err(),
            "ambient credential cannot serve v1"
        );
        config.operator_password = None;
        let mut unbounded = config.clone();
        unbounded.seeds = vec![NodeSpec::parse("127.0.0.1:1").unwrap(); MAX_V1_SEEDS + 1];
        assert!(
            matches!(Bridge::bind_v1(unbounded), Err(BridgeError::Config(message)) if message.contains("seeded nodes"))
        );
        let mut password_only = config.clone();
        password_only.require_webauthn = false;
        assert!(
            Bridge::bind_v1(password_only).is_err(),
            "v1 must require second factor"
        );
        let bridge = Bridge::bind_v1(config).expect("v1 bind");
        assert!(bridge.state.api_v1_only);
        let request = Request {
            method: "GET".into(),
            path: "/api/v1/keys".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![("Host".into(), format!("127.0.0.1:{}", bridge.state.port))],
            body: vec![],
            keep_alive: false,
        };
        let reply = route_v1_get(&bridge.state, &request);
        assert_eq!(
            reply.status, 401,
            "anonymous request is denied before unsupported classification"
        );
        let fleet = SessionFleet::new(
            vec![NodeSpec::parse("127.0.0.1:1").unwrap()],
            "low".into(),
            "pw".into(),
        )
        .unwrap();
        let (sid, _) = bridge.state.install_session("low".into(), fleet).unwrap();
        bridge.state.update_session(&sid, |session| {
            session.awaiting_2fa = false;
            session.factor = 2;
        });
        for path in [
            "/api/v1/records/census",
            "/api/v1/cluster/moveslots",
            "/api/v1/vector/search",
            "/api/v1/overview",
            "/api/v1/thermal",
            "/api/v1/fleet/thermal",
            "/api/v1/tasks",
            "/api/v1/metrics",
            "/api/v1/pubsub",
            "/api/v1/introspection/qkp",
            "/api/v1/introspection/bus",
            "/api/v1/introspection/crl",
            "/api/v1/log",
        ] {
            let request = Request {
                path: path.into(),
                headers: vec![
                    ("Host".into(), format!("127.0.0.1:{}", bridge.state.port)),
                    ("Cookie".into(), format!("qihse_browse={sid}")),
                ],
                method: "GET".into(),
                query: Default::default(),
                raw_query: String::new(),
                body: vec![],
                keep_alive: false,
            };
            let anonymous = Request {
                path: path.into(),
                method: "GET".into(),
                query: Default::default(),
                raw_query: String::new(),
                headers: vec![("Host".into(), format!("127.0.0.1:{}", bridge.state.port))],
                body: vec![],
                keep_alive: false,
            };
            assert_eq!(
                route_v1_get(&bridge.state, &anonymous).status,
                401,
                "{path}"
            );
            let response = route_v1_get(&bridge.state, &request);
            assert_eq!(response.status, 501, "{path}");
            assert_eq!(
                serde_json::from_slice::<Value>(&response.body).unwrap()["error_class"],
                "UNSUPPORTED",
                "{path}"
            );
        }
        for path in ["/api/v1/key", "/api/v1/keys"] {
            for (node, status) in [
                (None, 501),
                (Some("0"), 501),
                (Some(""), 400),
                (Some("abc"), 400),
                (Some("-1"), 400),
                (Some("184467440737095516160"), 400),
                (Some("1"), 400),
            ] {
                let mut query =
                    std::collections::BTreeMap::from([("name".into(), "pub:welcome".into())]);
                if let Some(node) = node {
                    query.insert("node".into(), node.into());
                }
                let request = Request {
                    path: path.into(),
                    headers: vec![
                        ("Host".into(), format!("127.0.0.1:{}", bridge.state.port)),
                        ("Cookie".into(), format!("qihse_browse={sid}")),
                    ],
                    method: "GET".into(),
                    query,
                    raw_query: String::new(),
                    body: vec![],
                    keep_alive: false,
                };
                assert_eq!(
                    route_v1_get(&bridge.state, &request).status,
                    status,
                    "{path} selector={node:?}"
                );
            }
        }
    }

    #[test]
    fn v1_login_backend_failure_is_502_not_a_session_or_503_busy() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let dead_seed = NodeSpec::parse(&format!(
            "127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        ))
        .unwrap();
        drop(listener);
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        config.seeds = vec![dead_seed];
        let bridge = Bridge::bind_v1(config).unwrap();
        let port = bridge.local_addr().port();
        let request = Request {
            method: "POST".into(),
            path: "/api/v1/login/password".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![
                ("Host".into(), format!("127.0.0.1:{port}")),
                ("Origin".into(), format!("http://127.0.0.1:{port}")),
            ],
            body: serde_json::to_vec(&json!({"username":"low","password":"pw"})).unwrap(),
            keep_alive: false,
        };
        let response = route_v1_post(&bridge.state, "127.0.0.1".parse().unwrap(), &request);
        assert_eq!(response.status, 502);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).unwrap()["error_class"],
            "DOWN"
        );
        assert!(lock(&bridge.state.sessions).is_empty());
    }

    #[test]
    fn v1_pending_sessions_are_bounded_and_sweep_frees_capacity() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind_v1(config).unwrap();
        let make_fleet = || {
            SessionFleet::new(
                vec![NodeSpec::parse("127.0.0.1:1").unwrap()],
                "low".into(),
                "pw".into(),
            )
            .unwrap()
        };
        for _ in 0..MAX_V1_SESSIONS {
            bridge
                .state
                .install_session("low".into(), make_fleet())
                .unwrap();
        }
        assert_eq!(lock(&bridge.state.sessions).len(), MAX_V1_SESSIONS);
        let error = bridge
            .state
            .install_session("low".into(), make_fleet())
            .unwrap_err();
        assert_eq!(error.code, "BUSY");
        assert_eq!(lock(&bridge.state.sessions).len(), MAX_V1_SESSIONS);
        for session in lock(&bridge.state.sessions).values_mut() {
            session.last_seen = unix_now() - 3600.0;
        }
        bridge.state.sweep_idle(10.0);
        assert!(lock(&bridge.state.sessions).is_empty());
        bridge
            .state
            .install_session("low".into(), make_fleet())
            .unwrap();
    }

    #[test]
    fn expired_cookie_cannot_revive_session_before_idle_sweep() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind(config).expect("bind");
        let state = &bridge.state;
        let make_fleet = || {
            SessionFleet::new(
                vec![NodeSpec::parse("127.0.0.1:1").unwrap()],
                "low".into(),
                "pw".into(),
            )
            .unwrap()
        };
        let (expired, _) = state.install_session("low".into(), make_fleet()).unwrap();
        let (active, _) = state.install_session("low".into(), make_fleet()).unwrap();
        let expired_fleet = lock(&state.sessions)[&expired].fleet.clone();
        lock(&state.sessions).get_mut(&expired).unwrap().last_seen =
            unix_now() - IDLE_TIMEOUT_S as f64 - 1.0;
        let request = |sid: &str| Request {
            method: "GET".into(),
            path: "/api/whoami".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![("Cookie".into(), format!("qihse_browse={sid}"))],
            body: vec![],
            keep_alive: false,
        };
        assert!(state.get_session(&request(&expired)).is_none());
        assert!(!lock(&state.sessions).contains_key(&expired));
        assert!(lock(&expired_fleet).is_closed());
        assert!(state.get_session(&request(&active)).is_some());
    }

    #[test]
    fn idle_sweep_removes_the_session_and_closes_its_controllers() {
        // Nothing is dialed: the sweeper's job is teardown, not probing.
        let bridge = Bridge::bind(test_config()).expect("bind");
        let state = &bridge.state;
        let fleet = SessionFleet::new(
            vec![NodeSpec::parse("127.0.0.1:1").expect("seed")],
            "u".into(),
            "p".into(),
        )
        .expect("fleet");
        let (sid, csrf) = state.install_session("u".into(), fleet).expect("install");
        assert_eq!(csrf.len(), 32, "24 random bytes, base64url");
        let fleet = lock(&state.sessions)[&sid].fleet.clone();
        lock(&state.sessions)
            .get_mut(&sid)
            .expect("installed")
            .last_seen = unix_now() - 3600.0;

        // Within the idle window the session and its controllers stay up.
        state.sweep_idle(7200.0);
        assert!(lock(&state.sessions).contains_key(&sid));
        assert!(!lock(&fleet).is_closed());

        let fresh_fleet = SessionFleet::new(
            vec![NodeSpec::parse("127.0.0.1:1").expect("seed")],
            "u".into(),
            "p".into(),
        )
        .expect("fleet");
        let (fresh_sid, _) = state.install_session("u".into(), fresh_fleet).unwrap();
        let fresh = lock(&state.sessions)[&fresh_sid].fleet.clone();
        // Past it: only the expired session is removed; the active fleet stays open.
        state.sweep_idle(IDLE_TIMEOUT_S as f64);
        assert!(!lock(&state.sessions).contains_key(&sid));
        assert!(lock(&fleet).is_closed());
        assert!(lock(&state.sessions).contains_key(&fresh_sid));
        assert!(!lock(&fresh).is_closed());
    }

    fn v1_request(
        state: &State,
        path: &str,
        body: Value,
        sid: Option<&str>,
        csrf: Option<&str>,
    ) -> Request {
        let mut headers = vec![
            ("Host".into(), format!("127.0.0.1:{}", state.port)),
            ("Origin".into(), format!("http://127.0.0.1:{}", state.port)),
        ];
        if let Some(sid) = sid {
            headers.push(("Cookie".into(), format!("qihse_browse={sid}")));
        }
        if let Some(csrf) = csrf {
            headers.push(("X-QIHSE-CSRF".into(), csrf.into()));
        }
        Request {
            method: "POST".into(),
            path: path.into(),
            query: Default::default(),
            raw_query: String::new(),
            headers,
            body: body.to_string().into_bytes(),
            keep_alive: false,
        }
    }

    #[test]
    fn v1_auth_dtos_reject_extra_fields_and_missing_bound_command() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind_v1(config).unwrap();
        let state = &bridge.state;
        for (path, body, class) in [
            (
                "/api/v1/login/password",
                json!({"username":"u", "password":"p", "role":"admin"}),
                "BAD_REQUEST",
            ),
            (
                "/api/v1/webauthn/begin",
                json!({"purpose":"action", "action":"bgsave"}),
                "BAD_ARG",
            ),
            (
                "/api/v1/webauthn/complete",
                json!({"purpose":"action", "credential":{}}),
                "BAD_REQUEST",
            ),
            (
                "/api/v1/webauthn/complete",
                json!({"purpose":"login", "credential":{}, "command":"BGSAVE"}),
                "BAD_REQUEST",
            ),
            (
                "/api/v1/action",
                json!({"action":"bgsave", "args":{}, "dispatch_token":"x", "credential":{}}),
                "BAD_REQUEST",
            ),
            (
                "/api/v1/action",
                json!({"action":"bgsave", "args":null, "dispatch_token":"x"}),
                "BAD_ARG",
            ),
        ] {
            let request = v1_request(state, path, body, None, None);
            let error = v1_auth_dto(&request).unwrap_err();
            assert_eq!(
                serde_json::from_slice::<Value>(&error.body).unwrap()["error_class"],
                class,
                "{path}"
            );
        }
        let valid = v1_request(
            state,
            "/api/v1/webauthn/complete",
            json!({"purpose":"action", "command":"BGSAVE", "credential":{}}),
            None,
            None,
        );
        assert!(v1_auth_dto(&valid).is_ok());
    }

    #[test]
    fn v1_requires_origin_session_csrf_and_typed_allowlisted_arguments() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind_v1(config).expect("bind");
        let state = &bridge.state;
        let peer = "127.0.0.1".parse().unwrap();
        let unauth = v1_request(
            state,
            "/api/v1/action",
            json!({"action":"bgsave"}),
            None,
            None,
        );
        assert_eq!(route_v1_post(state, peer, &unauth).status, 401);
        let fleet = SessionFleet::new(state.seeds.clone(), "analyst".into(), "pw".into()).unwrap();
        let (sid, csrf) = state.install_session("analyst".into(), fleet).unwrap();
        let mut request = v1_request(
            state,
            "/api/v1/action",
            json!({"action":"bgsave"}),
            Some(&sid),
            None,
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&route_v1_post(state, peer, &request).body).unwrap()
                ["error_class"],
            "CSRF"
        );
        request.headers.push(("X-QIHSE-CSRF".into(), csrf.clone()));
        assert_eq!(
            route_v1_post(state, peer, &request).status,
            403,
            "pending 2fa cannot dispatch"
        );
        request.headers.retain(|(name, _)| name != "Origin");
        assert_eq!(
            serde_json::from_slice::<Value>(&route_v1_post(state, peer, &request).body).unwrap()
                ["error_class"],
            "ORIGIN"
        );
        request
            .headers
            .push(("Origin".into(), "http://evil.invalid".into()));
        assert_eq!(route_v1_post(state, peer, &request).status, 403);
        request.headers.pop();
        request
            .headers
            .push(("Origin".into(), format!("http://127.0.0.1:{}", state.port)));
        state.update_session(&sid, |session| {
            session.awaiting_2fa = false;
            session.factor = 2;
        });
        for args in [
            json!(null),
            json!({"n": []}),
            json!({"n": 1.5}),
            json!({"unused": true}),
        ] {
            let malformed = v1_request(
                state,
                "/api/v1/action",
                json!({"action":"bgsave", "args":args}),
                Some(&sid),
                Some(&csrf),
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&route_v1_post(state, peer, &malformed).body)
                    .unwrap()["error_class"],
                "BAD_ARG"
            );
        }
        let forbidden = v1_request(
            state,
            "/api/v1/webauthn/begin",
            json!({"purpose":"action", "action":"moveslots", "args":{}}),
            Some(&sid),
            Some(&csrf),
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&route_v1_post(state, peer, &forbidden).body).unwrap()
                ["error_class"],
            "NOPERM"
        );
        for path in ["/api/v1/vector/search", "/api/v1/cluster/moveslots"] {
            let request = v1_request(state, path, json!({}), Some(&sid), None);
            assert_eq!(
                serde_json::from_slice::<Value>(&route_v1_post(state, peer, &request).body)
                    .unwrap()["error_class"],
                "CSRF"
            );
            let request = v1_request(state, path, json!({}), Some(&sid), Some(&csrf));
            let response = route_v1_post(state, peer, &request);
            assert_eq!(response.status, 501);
            assert_eq!(
                serde_json::from_slice::<Value>(&response.body).unwrap()["error_class"],
                "UNSUPPORTED"
            );
        }

        state.action_token_insert(
            Some(&session_for_test(state, &sid)),
            "invalid-case".into(),
            "FEDERATION STATE connected".into(),
        );
        let wrong_case = v1_request(
            state,
            "/api/v1/action",
            json!({"action":"fed_state", "args":{"state":"CONNECTED"}, "dispatch_token":"invalid-case"}),
            Some(&sid),
            Some(&csrf),
        );
        let reply = route_v1_post(state, peer, &wrong_case);
        assert_eq!(reply.status, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap()["error_class"],
            "BAD_ARG"
        );
        state.action_token_insert(
            Some(&session_for_test(state, &sid)),
            "proof".into(),
            "FEDERATION STATE connected".into(),
        );
        let tampered = v1_request(
            state,
            "/api/v1/action",
            json!({"action":"fed_state", "args":{"state":"degraded"}, "dispatch_token":"proof"}),
            Some(&sid),
            Some(&csrf),
        );
        let reply = route_v1_post(state, peer, &tampered);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap()["error_class"],
            "COMMAND_MISMATCH"
        );
        let original = v1_request(
            state,
            "/api/v1/action",
            json!({"action":"fed_state", "args":{"state":"connected"}, "dispatch_token":"proof"}),
            Some(&sid),
            Some(&csrf),
        );
        // A mismatched command does not consume the confirmation. The valid
        // command attempts the unavailable fixture seed, consuming its proof.
        let reply = route_v1_post(state, peer, &original);
        assert_eq!(
            serde_json::from_slice::<Value>(&reply.body).unwrap()["error_class"],
            "DOWN"
        );
        let replay = route_v1_post(state, peer, &original);
        assert_eq!(
            serde_json::from_slice::<Value>(&replay.body).unwrap()["error_class"],
            "NO_DISPATCH_TOKEN"
        );
    }

    #[test]
    fn action_proof_is_session_bound_single_use_under_concurrency() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind_v1(config).expect("bind");
        let state = &bridge.state;
        let fleet =
            || SessionFleet::new(state.seeds.clone(), "analyst".into(), "pw".into()).unwrap();
        let (sid, _) = state.install_session("analyst".into(), fleet()).unwrap();
        let (other, _) = state.install_session("analyst".into(), fleet()).unwrap();
        state.update_session(&sid, |session| {
            session.factor = 2;
            session.awaiting_2fa = false;
            session.factor_completed_ms = Some(1);
        });
        let first = session_for_test(state, &sid);
        assert!(state.action_token_insert(Some(&first), "proof".into(), "BGSAVE".into()));
        assert!(state
            .action_token_take(Some(&session_for_test(state, &other)), "proof")
            .is_none());
        let gate = Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let state = Arc::clone(state);
                let gate = Arc::clone(&gate);
                let sid = sid.clone();
                thread::spawn(move || {
                    gate.wait();
                    state.action_token_take(Some(&session_for_test(&state, &sid)), "proof")
                })
            })
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .filter(Option::is_some)
                .count(),
            1
        );
        assert!(state.action_token_take(Some(&first), "proof").is_none());
        state.action_token_insert(Some(&first), "expired".into(), "BGSAVE".into());
        lock(&state.sessions)
            .get_mut(&sid)
            .unwrap()
            .action_tokens
            .get_mut("expired")
            .unwrap()
            .2 = unix_now() - 1.;
        assert!(state.action_token_take(Some(&first), "expired").is_none());
        state.action_token_insert(Some(&first), "principal".into(), "BGSAVE".into());
        let mut wrong_principal = session_for_test(state, &sid);
        wrong_principal.username = "other".into();
        assert!(state
            .action_token_take(Some(&wrong_principal), "principal")
            .is_none());
        assert_eq!(
            state
                .action_token_take(Some(&first), "principal")
                .as_deref(),
            Some("BGSAVE")
        );
        assert!(state.action_token_take(Some(&first), "principal").is_none());
    }

    #[test]
    fn principal_sessions_cannot_read_another_principals_process_log() {
        let mut config = test_config();
        config.mode = BridgeMode::Login;
        config.operator_password = None;
        let bridge = Bridge::bind_v1(config).expect("bind");
        let state = &bridge.state;
        let fleet =
            |user: &str| SessionFleet::new(state.seeds.clone(), user.into(), "pw".into()).unwrap();
        let (owner, _) = state
            .install_session("owner".into(), fleet("owner"))
            .unwrap();
        let (other, _) = state
            .install_session("other".into(), fleet("other"))
            .unwrap();
        state.update_session(&other, |session| {
            session.awaiting_2fa = false;
            session.factor = 2;
        });
        state.log(
            "action",
            "ACTION principal=owner cmd=FEDERATION TRUST.SET secret-argument",
        );
        let reader = session_for_test(state, &other);
        let request = Request {
            method: "GET".into(),
            path: "/api/log".into(),
            query: Default::default(),
            raw_query: String::new(),
            headers: vec![],
            body: vec![],
            keep_alive: false,
        };
        let response =
            route_get_api(state, &request, &mut lock(&reader.fleet), Some(&reader)).unwrap();
        assert_eq!(response.status, 403);
        assert!(!String::from_utf8_lossy(&response.body).contains("secret-argument"));
        let v1 = Request {
            path: "/api/v1/log".into(),
            headers: vec![
                ("Host".into(), format!("127.0.0.1:{}", state.port)),
                ("Cookie".into(), format!("qihse_browse={other}")),
            ],
            ..request
        };
        let response = route_v1_get(state, &v1);
        assert_eq!(response.status, 501);
        assert!(!String::from_utf8_lossy(&response.body).contains("secret-argument"));
        assert!(lock(&state.sessions).contains_key(&owner));
    }

    #[test]
    fn uncertain_mutation_send_is_never_a_retryable_v1_failure() {
        let error = json!({"error_class":"UNREACHABLE", "message":"connection closed after send"});
        let response = v1_action_failure(&error);
        assert_eq!(response.status, 502);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["error_class"], "ACTION_OUTCOME_UNKNOWN");
        assert!(body["message"].as_str().unwrap().contains("do not retry"));
        assert_eq!(
            v1_action_failure(&json!({"error_class":"NOPERM", "message":"denied"})).status,
            403
        );
    }

    #[test]
    fn action_json_rejects_nonscalar_values_and_separates_legacy_from_v1_state() {
        for malformed in [
            json!(null),
            json!([]),
            json!({"x": []}),
            json!({"x": {}}),
            json!({"x": null}),
            json!({"x": 18446744073709551615u64}),
        ] {
            assert_eq!(
                action_args(Some(&malformed), false).unwrap_err().code,
                "BAD_ARG"
            );
        }
        let state = json!({"state": "mAiNtEnAnCe"});
        let legacy = action_args(Some(&state), true).unwrap();
        let v1 = action_args(Some(&state), false).unwrap();
        assert_eq!(legacy.get("state"), Some(&Arg::Text("MAINTENANCE".into())));
        assert_eq!(v1.get("state"), Some(&Arg::Text("mAiNtEnAnCe".into())));
        let seeds = [NodeSpec::parse("127.0.0.1:7100").unwrap()];
        assert_eq!(
            ActionRegistry::builtins()
                .prepare_with_seeds(&seeds, "fed_state", &legacy)
                .unwrap()
                .canonical,
            "FEDERATION STATE MAINTENANCE"
        );
        let frozen = action_args(Some(&json!({"state": "maintenance"})), false).unwrap();
        assert_eq!(
            ActionRegistry::builtins()
                .prepare_with_seeds(&seeds, "fed_state", &frozen)
                .unwrap()
                .canonical,
            "FEDERATION STATE maintenance"
        );
    }

    fn session_for_test(state: &State, sid: &str) -> SessionHandle {
        SessionHandle {
            sid: sid.into(),
            username: "analyst".into(),
            csrf: "csrf".into(),
            factor: 2,
            awaiting_2fa: false,
            fleet: lock(&state.sessions)[sid].fleet.clone(),
        }
    }
}
