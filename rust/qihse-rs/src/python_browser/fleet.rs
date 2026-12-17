//! Session-scoped fleet of authenticated controllers
//! (`python/qihse/browser/fleet.py`).
//!
//! Security model, unchanged from the Python module:
//!
//! * Nodes are EXPLICIT seeds only. `CLUSTER NODES`/`SLOTS` output is parsed
//!   for *display* and is NEVER dialed: a spoofed node must not be able to make
//!   this process connect and AUTH anywhere (credential exfiltration).
//! * One controller per node per SESSION, authenticated with the session's own
//!   credentials. There is no shared/background system-credential poller — a
//!   session can only ever see what its own principal can see (confused
//!   deputy).
//! * Command execution is serialized by the session lock the bridge holds; the
//!   controller is synchronous/single-socket.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};

use super::{unix_now, BrowserError};
use crate::controller::{ControllerClient, ControllerConfig, ControllerError, Credentials, Reply};
use crate::qkp::QkpClientConfig;

pub const IDLE_TIMEOUT_S: u64 = 900;
pub const FEDERATION_CACHE_S: f64 = 5.0;
/// Default 20 s: AUTH runs the server-side CNSA 2.0 KDF (PBKDF2 600k
/// iterations), which alone can take seconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 20_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NodeSpec {
    pub host: String,
    pub port: u16,
}

impl NodeSpec {
    pub fn parse(text: &str) -> Result<Self, BrowserError> {
        let (host, port) = text
            .rsplit_once(':')
            .ok_or_else(|| BrowserError::BadArg("expected host:port".into()))?;
        if host.is_empty()
            || !(host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                || host.parse::<std::net::Ipv6Addr>().is_ok())
        {
            return Err(BrowserError::BadArg("invalid seeded host".into()));
        }
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BrowserError::BadArg("invalid port".into()));
        }
        let port = port
            .parse()
            .map_err(|_| BrowserError::BadArg("invalid port".into()))?;
        if port == 0 {
            return Err(BrowserError::BadArg("invalid port".into()));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    pub fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Translate a browser/controller error into a JSON-safe error object. The
/// server's own error class is preserved verbatim; the bridge never fabricates
/// a different refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApiError {
    pub error_class: String,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.error_class, self.message)
    }
}

pub fn api_error(error: &BrowserError) -> ApiError {
    let (error_class, message) = match error {
        BrowserError::Server { class, message } => (class.clone(), message.clone()),
        BrowserError::Controller(ControllerError::Transport(e)) => {
            // Connection-level failures are "node down"; anything else on the
            // socket is "unreachable" (mirrors the Python controller's split
            // between ControllerConnectionError and ControllerTransportError).
            let down = matches!(
                e.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::NotConnected
                    | ErrorKind::AddrNotAvailable
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            );
            (
                if down { "DOWN" } else { "UNREACHABLE" }.to_owned(),
                e.to_string(),
            )
        }
        BrowserError::Controller(ControllerError::Timeout | ControllerError::Closed) => {
            ("UNREACHABLE".to_owned(), error.to_string())
        }
        _ => ("BRIDGE_CLIENT".to_owned(), error.to_string()),
    };
    ApiError {
        error_class,
        message,
    }
}

/// Every call uses the principal bound to this backend. A backend MUST NOT
/// substitute an unauthenticated connection or a different user's session.
pub trait AuthenticatedFleet {
    fn seeds(&self) -> &[NodeSpec];

    /// The principal every call authenticates as (audit log lines only).
    fn principal(&self) -> &str {
        ""
    }

    fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError>;

    /// A SCAN continuation must use the same live authenticated socket; a
    /// reconnect invalidates the server-owned cursor rather than retrying it.
    fn scan_continuation(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        self.call(node, args)
    }

    /// Dispatch one mutation attempt. Implementations must not retry or move
    /// to another seed after the command may have reached the server.
    fn call_mutation(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError>;

    /// `check=False`: a server `-CLASS message` reply is returned in band as
    /// [`Reply::Error`] instead of failing the call. Transport failures still
    /// fail.
    fn call_unchecked(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        match self.call(node, args) {
            Err(BrowserError::Server { class, message }) => Ok(Reply::Error { class, message }),
            other => other,
        }
    }
}

/// Run on the first node that answers (single-node facts like
/// FEDERATION.STATUS or CLUSTER topology are fleet-wide). A refusal for the
/// session's principal is authoritative: no failover.
pub fn call_any<F: AuthenticatedFleet>(
    fleet: &mut F,
    args: &[&[u8]],
) -> Result<(usize, Reply), BrowserError> {
    let mut last: Option<BrowserError> = None;
    for node in 0..fleet.seeds().len() {
        match fleet.call(node, args) {
            Ok(reply) => return Ok((node, reply)),
            Err(error) if error.is_authoritative() => return Err(error),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| BrowserError::BadArg("no seeded node".into())))
}

/// `call_any` with `check=False`: the first node that *answers* (even with a
/// server error reply) wins; only transport failures move on.
pub fn call_any_unchecked<F: AuthenticatedFleet>(
    fleet: &mut F,
    args: &[&[u8]],
) -> Result<(usize, Reply), BrowserError> {
    let mut last: Option<BrowserError> = None;
    for node in 0..fleet.seeds().len() {
        match fleet.call_unchecked(node, args) {
            Ok(reply) => return Ok((node, reply)),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| BrowserError::BadArg("no seeded node".into())))
}

/// Native identity metadata from CLIENT AUTHCTX, not a WebAuthn or KEYSTONE proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeAuthContext {
    pub user_id: u32,
    pub tenant_id: u32,
    pub role: u16,
    pub classification: u16,
    pub sci: u16,
    pub generation: u64,
}

impl NativeAuthContext {
    fn parse(reply: Reply) -> Result<Self, BrowserError> {
        let Reply::Array(fields) = reply else {
            return Err(BrowserError::WrongReply("CLIENT AUTHCTX array"));
        };
        let [Reply::Int(user_id), Reply::Int(tenant_id), Reply::Int(role), Reply::Int(classification), Reply::Int(sci), Reply::Int(generation)] =
            fields.as_slice()
        else {
            return Err(BrowserError::WrongReply("CLIENT AUTHCTX six integers"));
        };
        Ok(Self {
            user_id: (*user_id)
                .try_into()
                .map_err(|_| BrowserError::WrongReply("CLIENT AUTHCTX user ID"))?,
            tenant_id: (*tenant_id)
                .try_into()
                .map_err(|_| BrowserError::WrongReply("CLIENT AUTHCTX tenant"))?,
            role: (*role)
                .try_into()
                .map_err(|_| BrowserError::WrongReply("CLIENT AUTHCTX role"))?,
            classification: (*classification)
                .try_into()
                .map_err(|_| BrowserError::WrongReply("CLIENT AUTHCTX classification"))?,
            sci: (*sci)
                .try_into()
                .map_err(|_| BrowserError::WrongReply("CLIENT AUTHCTX SCI"))?,
            generation: (*generation)
                .try_into()
                .map_err(|_| BrowserError::WrongReply("CLIENT AUTHCTX generation"))?,
        })
    }
}

/// Real RESP implementation: lazy AUTH on each explicitly seeded node, never on
/// topology-supplied addresses. No default/ambient credential path.
pub struct SessionFleet {
    seeds: Vec<NodeSpec>,
    username: String,
    password: String,
    timeout_ms: u64,
    qkp: Option<QkpClientConfig>,
    clients: Vec<Option<ControllerClient>>,
    login_seed: Option<usize>,
    login_established: bool,
    fed_cache: Option<(f64, Value)>,
    closed: bool,
    pub(super) pending_scan: Option<super::v2::PendingScan>,
}

impl SessionFleet {
    pub fn new(
        seeds: Vec<NodeSpec>,
        username: String,
        password: String,
    ) -> Result<Self, BrowserError> {
        if seeds.is_empty()
            || username.is_empty()
            || password.is_empty()
            || username.contains('\0')
            || password.contains('\0')
        {
            return Err(BrowserError::BadArg(
                "seeds and explicit credentials required".into(),
            ));
        }
        for seed in &seeds {
            if NodeSpec::parse(&seed.addr())? != *seed {
                return Err(BrowserError::BadArg("invalid seed".into()));
            }
        }
        let clients = std::iter::repeat_with(|| None).take(seeds.len()).collect();
        Ok(Self {
            seeds,
            username,
            password,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            qkp: None,
            clients,
            login_seed: None,
            login_established: false,
            fed_cache: None,
            closed: false,
            pending_scan: None,
        })
    }

    /// Per-round-trip deadline in milliseconds (zero keeps the default).
    pub fn with_timeout(mut self, timeout_ms: u64) -> Self {
        if timeout_ms > 0 {
            self.timeout_ms = timeout_ms;
        }
        self
    }

    /// Apply the same explicit sealed identity and peer policy to every seed.
    pub fn with_qkp(mut self, qkp: Option<QkpClientConfig>) -> Self {
        self.clients.iter_mut().for_each(|client| *client = None);
        self.login_seed = None;
        self.fed_cache = None;
        self.qkp = qkp;
        self
    }

    pub fn nodes(&self) -> &[NodeSpec] {
        &self.seeds
    }

    /// Authenticate against the first reachable seed. A credentials refusal is
    /// final (credentials are cluster-wide) and tears every controller down;
    /// connection errors skip to the next seed. Only ONE KDF exchange happens
    /// per login attempt (login-DoS bound).
    pub fn connect_seed(&mut self) -> Result<usize, BrowserError> {
        let mut last: Option<BrowserError> = None;
        for idx in 0..self.seeds.len() {
            match self.ensure(idx) {
                Ok(_) => {
                    if !self.login_established {
                        self.login_seed = Some(idx);
                        self.login_established = true;
                    }
                    return Ok(idx);
                }
                Err(error @ BrowserError::Server { .. }) => {
                    // connect() only performs AUTH, so a server error here IS
                    // the refusal.
                    self.close();
                    return Err(error);
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or(BrowserError::Controller(ControllerError::Closed)))
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.login_seed = None;
        self.pending_scan = None;
        // ControllerClient is not Clone, so neither `vec![None; n]` nor
        // clippy's `repeat_n` suggestion is available.
        #[allow(clippy::unnecessary_lazy_evaluations)]
        let fresh = std::iter::repeat_with(|| None)
            .take(self.seeds.len())
            .collect();
        self.clients = fresh;
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    fn ensure(&mut self, idx: usize) -> Result<&mut ControllerClient, BrowserError> {
        let connected =
            matches!(self.clients.get(idx), Some(Some(client)) if client.is_connected());
        if !connected {
            if self.login_seed == Some(idx) {
                self.login_seed = None;
            }
            if self
                .pending_scan
                .as_ref()
                .is_some_and(|scan| scan.node == idx)
            {
                self.pending_scan = None;
            }
            let seed = &self.seeds[idx];
            let mut config = ControllerConfig::new(
                seed.host.clone(),
                seed.port,
                Credentials::Password {
                    username: self.username.clone(),
                    password: self.password.clone(),
                },
            );
            config.timeout = Duration::from_millis(self.timeout_ms);
            config.qkp = self.qkp.clone();
            self.clients[idx] = Some(ControllerClient::connect(&config)?);
        }
        Ok(self.clients[idx].as_mut().expect("connected above"))
    }

    /// Read the original login socket only. A new AUTH on a reconnected socket
    /// cannot inherit the live browser SID's factor state.
    pub fn auth_context(
        &mut self,
        node: usize,
        username: &str,
    ) -> Result<NativeAuthContext, BrowserError> {
        if self.closed || self.login_seed != Some(node) || self.username != username {
            return Err(BrowserError::BadArg(
                "login socket or principal mismatch".into(),
            ));
        }
        let Some(Some(client)) = self.clients.get_mut(node) else {
            self.login_seed = None;
            return Err(BrowserError::Controller(ControllerError::Closed));
        };
        if !client.is_connected() {
            self.login_seed = None;
            return Err(BrowserError::Controller(ControllerError::Closed));
        }
        let reply = client
            .call(&[b"CLIENT", b"AUTHCTX"])
            .map_err(BrowserError::from);
        if !client.is_connected() {
            self.login_seed = None;
            self.clients[node] = None;
            return Err(BrowserError::Controller(ControllerError::Closed));
        }
        NativeAuthContext::parse(reply?)
    }

    fn call_once(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        if args.first().is_some_and(|cmd| {
            cmd.eq_ignore_ascii_case(b"AUTH") || cmd.eq_ignore_ascii_case(b"HELLO")
        }) {
            self.login_seed = None;
        }
        let result = self.ensure(node)?.call(args).map_err(BrowserError::from);
        if matches!(self.clients[node], Some(ref client) if !client.is_connected()) {
            self.clients[node] = None;
        }
        result
    }

    /// Federation pane data (on-demand, cached briefly).
    pub fn federation(&mut self) -> Value {
        let now = unix_now();
        if let Some((at, cached)) = &self.fed_cache {
            if now - at < FEDERATION_CACHE_S {
                return cached.clone();
            }
        }
        let out = federation(self);
        self.fed_cache = Some((now, out.clone()));
        out
    }
}

impl AuthenticatedFleet for SessionFleet {
    fn seeds(&self) -> &[NodeSpec] {
        &self.seeds
    }

    fn principal(&self) -> &str {
        &self.username
    }

    /// Run one read command on node `node`. Dead connections reconnect
    /// (re-AUTH) once, then surface as DOWN/UNREACHABLE.
    fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        if self.closed || node >= self.seeds.len() {
            return Err(BrowserError::BadArg("node is not seeded".into()));
        }
        if self.pending_scan.is_some()
            && args.first().is_some_and(|cmd| {
                cmd.eq_ignore_ascii_case(b"SCAN")
                    || cmd.eq_ignore_ascii_case(b"HSCAN")
                    || cmd.eq_ignore_ascii_case(b"SSCAN")
                    || cmd.eq_ignore_ascii_case(b"ZSCAN")
                    || cmd.eq_ignore_ascii_case(b"LSCAN")
                    || (cmd.eq_ignore_ascii_case(b"FEDERATION")
                        && args
                            .get(1)
                            .is_some_and(|sub| sub.eq_ignore_ascii_case(b"NS.PAGE")))
            })
        {
            return Err(BrowserError::BadArg(
                "v2 collection continuation is pending".into(),
            ));
        }
        match self.call_once(node, args) {
            Err(error) if error.is_connection_error() => self.call_once(node, args),
            other => other,
        }
    }

    fn scan_continuation(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        if self.closed || node >= self.seeds.len() {
            return Err(BrowserError::BadArg("node is not seeded".into()));
        }
        if !matches!(self.clients[node], Some(ref client) if client.is_connected()) {
            self.pending_scan = None;
            return Err(BrowserError::Controller(ControllerError::Closed));
        }
        self.call_once(node, args)
    }

    /// Run one mutation command. There is no reconnect: after a transport
    /// error the command may already have been accepted by the server.
    fn call_mutation(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        if self.closed || node >= self.seeds.len() {
            return Err(BrowserError::BadArg("node is not seeded".into()));
        }
        self.call_once(node, args)
    }
}

pub fn healthy_indices<F: AuthenticatedFleet>(fleet: &mut F) -> Vec<usize> {
    (0..fleet.seeds().len())
        .filter(|idx| fleet.call(*idx, &[b"PING"]).is_ok())
        .collect()
}

/// Map a host:port back to a SEEDED node index — the only addresses this
/// process will ever talk to.
pub fn spec_for_addr(seeds: &[NodeSpec], host: &str, port: u16) -> Option<usize> {
    seeds
        .iter()
        .position(|seed| seed.host.eq_ignore_ascii_case(host) && seed.port == port)
}

/// `'-MOVED 1234 10.0.0.5:7101'` → seeded index or None. A MOVED pointing at
/// an unseeded address is an error, not a dial.
///
/// The message the controller carries excludes the class token
/// (`"1234 10.0.0.5:7101"`); the Python helper required three parts and so
/// never matched. The last `host:port` token is taken either way.
pub fn moved_retarget(seeds: &[NodeSpec], moved_message: &str) -> Option<usize> {
    let target = moved_message
        .split_whitespace()
        .rev()
        .find(|part| part.contains(':'))?;
    let (host, port) = target.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse().ok()?;
    spec_for_addr(seeds, host, port)
}

/// UTF-8 text for simple/bulk replies (lossy), empty for anything else.
pub fn lossy(reply: &Reply) -> String {
    match reply {
        Reply::Simple(s) => s.clone(),
        Reply::Bulk(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn int_of(reply: &Reply) -> Option<i64> {
    match reply {
        Reply::Int(n) => Some(*n),
        Reply::Bulk(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
        Reply::Simple(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Render a controller reply as JSON-safe data, byte-exact for text, structure
/// preserved for aggregates (renderer of runtime truth).
pub fn reply_to_json(reply: &Reply) -> Value {
    match reply {
        Reply::Simple(s) => Value::String(s.clone()),
        Reply::Bulk(b) => Value::String(String::from_utf8_lossy(b).into_owned()),
        Reply::Int(n) => Value::from(*n),
        Reply::Nil => Value::Null,
        Reply::Error { class, message } => {
            let text = if message.is_empty() {
                class.clone()
            } else {
                format!("{class} {message}")
            };
            json!({ "__error": text })
        }
        Reply::Array(items) => Value::Array(items.iter().map(reply_to_json).collect()),
    }
}

pub fn parse_kv_blob(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            line.split_once(':')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        })
        .collect()
}

fn kv_to_json(reply: &Reply) -> Value {
    Value::Object(
        parse_kv_blob(&lossy(reply))
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClusterNodeLine {
    pub id: String,
    pub addr: String,
    pub flags: Vec<String>,
    pub myself: bool,
    pub master: Option<String>,
    pub ping_sent: Option<String>,
    pub pong_recv: Option<String>,
    pub config_epoch: Option<String>,
    pub link_state: Option<String>,
    pub slots: Vec<String>,
}

/// CLUSTER NODES line → record (display only; never a dial target).
///
/// Column layout is the wire format `qihse_resp_handle_nodes` emits
/// (`id addr flags master ping-sent pong-recv config-epoch link-state
/// slots…`). The Python parser read `flags` from column 3 — the master
/// column — so `myself`/`flags` never rendered; this port indexes the real
/// layout.
pub fn parse_cluster_node_line(line: &str) -> ClusterNodeLine {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let flags: Vec<String> = parts
        .get(2)
        .map(|f| f.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    let at = |i: usize| parts.get(i).map(|s| (*s).to_owned());
    ClusterNodeLine {
        id: at(0).unwrap_or_else(|| "?".into()),
        addr: at(1).unwrap_or_else(|| "?".into()),
        myself: flags.iter().any(|flag| flag == "myself"),
        master: match parts.get(3) {
            Some(&"-") => None,
            _ => at(3),
        },
        flags,
        ping_sent: at(4),
        pong_recv: at(5),
        config_epoch: at(6),
        link_state: at(7),
        slots: parts
            .get(8..)
            .map(|s| s.iter().map(|x| (*x).to_owned()).collect())
            .unwrap_or_default(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SlotRun {
    pub start: i64,
    pub end: i64,
    pub count: i64,
    pub owner_id: String,
    pub owner_addr: String,
}

fn slot_run(run: &Reply) -> Option<SlotRun> {
    let Reply::Array(parts) = run else {
        return None;
    };
    if parts.len() < 3 {
        return None;
    }
    let start = int_of(&parts[0])?;
    let end = int_of(&parts[1])?;
    let host = match &parts[2] {
        Reply::Array(address) => {
            let host = address.first().map(lossy).unwrap_or_else(|| "?".into());
            let port = address.get(1).and_then(int_of).unwrap_or(0);
            let id = address.get(2).map(lossy).unwrap_or_else(|| "?".into());
            (host, port, id)
        }
        _ => ("?".into(), 0, "?".into()),
    };
    Some(SlotRun {
        start,
        end,
        count: end - start + 1,
        owner_id: host.2,
        owner_addr: format!("{}:{}", host.0, host.1),
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct Topology {
    pub nodes_text: Vec<ClusterNodeLine>,
    pub slots: Vec<SlotRun>,
    pub error: Option<ApiError>,
}

/// CLUSTER NODES + SLOTS rendered for display; the addresses in here are NOT
/// connection targets for this process.
pub fn topology<F: AuthenticatedFleet>(fleet: &mut F) -> Topology {
    let mut out = Topology {
        nodes_text: Vec::new(),
        slots: Vec::new(),
        error: None,
    };
    match call_any(fleet, &[b"CLUSTER", b"NODES"]) {
        Ok((_, reply)) => {
            out.nodes_text = lossy(&reply)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(parse_cluster_node_line)
                .collect();
        }
        Err(error) => out.error = Some(api_error(&error)),
    }
    match call_any(fleet, &[b"CLUSTER", b"SLOTS"]) {
        Ok((_, Reply::Array(runs))) => out.slots = runs.iter().filter_map(slot_run).collect(),
        Ok(_) => {}
        Err(error) => {
            if out.error.is_none() {
                out.error = Some(api_error(&error));
            }
        }
    }
    out
}

/// Map 'host:port' (lowercased) → owned slot count, from SLOTS.
pub fn slot_owners_from(topology: &Topology) -> BTreeMap<String, usize> {
    let mut owners: BTreeMap<String, usize> = BTreeMap::new();
    for run in &topology.slots {
        *owners
            .entry(run.owner_addr.to_ascii_lowercase())
            .or_insert(0) += run.count.max(0) as usize;
    }
    owners
}

pub fn slot_owners<F: AuthenticatedFleet>(fleet: &mut F) -> BTreeMap<String, usize> {
    slot_owners_from(&topology(fleet))
}

/// Index of the seeded node that owns key's slot, or None when unknown (the
/// caller falls back to the first healthy node and lets the server's MOVED
/// answer settle it — never by dialing the advertised owner).
pub fn owner_for_key<F: AuthenticatedFleet>(fleet: &mut F, key: &str) -> Option<usize> {
    let slot = i64::from(super::keyslot(key.as_bytes()));
    let Ok((_, reply)) = call_any(fleet, &[b"CLUSTER", b"SLOTS"]) else {
        return None;
    };
    let Reply::Array(runs) = reply else {
        return None;
    };
    for run in &runs {
        let Some(run) = slot_run(run) else { continue };
        if run.start <= slot && slot <= run.end {
            let (host, port) = run.owner_addr.rsplit_once(':')?;
            let port = port.parse().ok()?;
            return spec_for_addr(fleet.seeds(), host, port);
        }
    }
    None
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeSnapshot {
    pub index: usize,
    pub addr: String,
    pub up: bool,
    pub latency_ms: Option<f64>,
    pub role: Option<Value>,
    pub dbsize: Option<i64>,
    pub error: Option<ApiError>,
    pub age_s: Option<f64>,
    pub clients: Option<String>,
    pub version: Option<String>,
    pub pubsub_channels: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fed_state: Option<Value>,
    pub slots: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    pub ts: f64,
    pub nodes: Vec<NodeSnapshot>,
    pub cluster: Value,
}

fn node_state<F: AuthenticatedFleet>(
    fleet: &mut F,
    idx: usize,
    entry: &mut NodeSnapshot,
) -> Result<(), BrowserError> {
    let role = fleet.call(idx, &[b"ROLE"])?;
    entry.role = Some(reply_to_json(&role));
    let Reply::Int(dbsize) = fleet.call(idx, &[b"DBSIZE"])? else {
        return Err(BrowserError::WrongReply("DBSIZE integer"));
    };
    entry.dbsize = Some(dbsize);
    // Cheap INFO for identity/version/clients (one blob, fixed cost).
    let info = fleet.call_unchecked(idx, &[b"INFO"])?;
    if let Reply::Bulk(bytes) = &info {
        let parsed = parse_kv_blob(&String::from_utf8_lossy(bytes));
        entry.clients = parsed.get("connected_clients").cloned();
        entry.version = parsed
            .get("qihse_version")
            .filter(|v| !v.is_empty())
            .or_else(|| parsed.get("redis_version"))
            .cloned();
        entry.pubsub_channels = parsed.get("active_channels").cloned();
    }
    let myid = fleet.call_unchecked(idx, &[b"CLUSTER", b"MYID"])?;
    if matches!(myid, Reply::Bulk(_) | Reply::Simple(_)) {
        entry.id = Some(lossy(&myid));
    }
    // Per-node federation state (NOPERM renders as such).
    let fed = fleet.call_unchecked(idx, &[b"FEDERATION", b"STATUS"])?;
    match &fed {
        Reply::Bulk(bytes) => {
            if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) {
                entry.fed_state = map.get("federation_state").cloned();
            }
        }
        Reply::Error { class, message } => {
            let shown = if message.is_empty() {
                class.as_str()
            } else {
                message.as_str()
            };
            entry.fed_state = Some(Value::String(shown.chars().take(40).collect()));
        }
        _ => {}
    }
    Ok(())
}

/// Core per-node state (cheap commands only, ~1 RTT each). Topology/summary
/// come from any one node — display-only, never dialed.
pub fn snapshot<F: AuthenticatedFleet>(fleet: &mut F) -> Snapshot {
    let ts = unix_now();
    let seeds: Vec<NodeSpec> = fleet.seeds().to_vec();
    let mut nodes = Vec::with_capacity(seeds.len());
    for (idx, spec) in seeds.iter().enumerate() {
        let mut entry = NodeSnapshot {
            index: idx,
            addr: spec.addr(),
            up: false,
            latency_ms: None,
            role: None,
            dbsize: None,
            error: None,
            age_s: None,
            clients: None,
            version: None,
            pubsub_channels: None,
            id: None,
            fed_state: None,
            slots: 0,
        };
        let started = Instant::now();
        match node_state(fleet, idx, &mut entry) {
            Ok(()) => {
                entry.up = true;
                entry.latency_ms = Some(round2(started.elapsed().as_secs_f64() * 1000.0));
            }
            Err(error) => entry.error = Some(api_error(&error)),
        }
        nodes.push(entry);
    }
    let cluster = match call_any(fleet, &[b"CLUSTER", b"INFO"]) {
        Ok((_, reply)) => kv_to_json(&reply),
        Err(error) => json!({ "error": api_error(&error) }),
    };
    let owners = slot_owners_from(&topology(fleet));
    for entry in &mut nodes {
        entry.slots = owners
            .get(&entry.addr.to_ascii_lowercase())
            .copied()
            .unwrap_or(0);
    }
    Snapshot { ts, nodes, cluster }
}

/// Federation pane: on-demand status (operator-tab data).
pub fn federation<F: AuthenticatedFleet>(fleet: &mut F) -> Value {
    let mut out = json!({ "status": null, "error": null });
    match call_any(fleet, &[b"FEDERATION", b"STATUS"]) {
        Ok((_, reply)) => match serde_json::from_str::<Value>(&lossy(&reply)) {
            Ok(status) => out["status"] = status,
            Err(_) => {
                out["error"] = json!(ApiError {
                    error_class: "BRIDGE_CLIENT".into(),
                    message: "FEDERATION STATUS reply is not JSON".into(),
                })
            }
        },
        Err(error) => out["error"] = json!(api_error(&error)),
    }
    out
}

#[cfg(test)]
mod auth_context_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn command(stream: &TcpStream) -> Vec<Vec<u8>> {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let count: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
        (0..count)
            .map(|_| {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let len: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                let mut bytes = vec![0; len + 2];
                reader.read_exact(&mut bytes).unwrap();
                bytes.truncate(len);
                bytes
            })
            .collect()
    }

    #[test]
    fn auth_context_accepts_only_six_exact_in_range_integers() {
        let valid = [0, 77, 2, u16::MAX as i64, u16::MAX as i64, i64::MAX];
        let reply = |values: &[i64]| Reply::Array(values.iter().copied().map(Reply::Int).collect());
        let context = NativeAuthContext::parse(reply(&valid)).unwrap();
        assert_eq!(context.user_id, 0);
        assert_eq!(context.tenant_id, 77);
        assert_eq!(context.classification, u16::MAX);
        assert_eq!(context.sci, u16::MAX);
        assert_eq!(context.generation, i64::MAX as u64);
        for malformed in [
            Reply::Bulk(b"0 77 2 4 0 1".to_vec()),
            Reply::Array(vec![]),
            Reply::Array(vec![Reply::Int(0); 7]),
            Reply::Array(vec![
                Reply::Int(0),
                Reply::Int(77),
                Reply::Int(2),
                Reply::Int(4),
                Reply::Int(0),
                Reply::Bulk(b"1".to_vec()),
            ]),
        ] {
            assert!(NativeAuthContext::parse(malformed).is_err());
        }
        for index in 0..6 {
            let mut negative = valid;
            negative[index] = -1;
            assert!(NativeAuthContext::parse(reply(&negative)).is_err());
        }
        for (index, overflow) in [
            (0, u32::MAX as i64 + 1),
            (1, u32::MAX as i64 + 1),
            (2, u16::MAX as i64 + 1),
            (3, u16::MAX as i64 + 1),
            (4, u16::MAX as i64 + 1),
        ] {
            let mut out_of_range = valid;
            out_of_range[index] = overflow;
            assert!(NativeAuthContext::parse(reply(&out_of_range)).is_err());
        }
    }

    #[test]
    fn explicit_reauth_never_inherits_browser_factor_or_rebinds() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(command(&socket)[0], b"AUTH");
            socket.write_all(b"+OK\r\n").unwrap();
            assert_eq!(command(&socket)[0], b"AUTH");
            socket.write_all(b"+OK\r\n").unwrap();
        });
        let mut fleet = SessionFleet::new(
            vec![NodeSpec::parse(&format!("127.0.0.1:{port}")).unwrap()],
            "analyst".into(),
            "password".into(),
        )
        .unwrap();
        fleet.connect_seed().unwrap();
        assert!(matches!(
            fleet.call(0, &[b"AUTH", b"other", b"password"]),
            Ok(Reply::Simple(_))
        ));
        assert!(fleet.auth_context(0, "analyst").is_err());
        assert_eq!(fleet.connect_seed().unwrap(), 0);
        assert!(
            fleet.auth_context(0, "analyst").is_err(),
            "connect_seed cannot rebind"
        );
        peer.join().unwrap();
    }

    #[test]
    fn original_login_socket_only_and_no_principal_substitution() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            assert_eq!(command(&first)[0], b"AUTH");
            first.write_all(b"+OK\r\n").unwrap();
            assert_eq!(
                command(&first),
                vec![b"CLIENT".to_vec(), b"AUTHCTX".to_vec()]
            );
            first
                .write_all(b"*6\r\n:6001\r\n:0\r\n:2\r\n:2\r\n:0\r\n:7\r\n")
                .unwrap();
            drop(first);
            let (mut second, _) = listener.accept().unwrap();
            assert_eq!(command(&second)[0], b"AUTH");
            second.write_all(b"+OK\r\n").unwrap();
            assert_eq!(command(&second)[0], b"PING");
            second.write_all(b"+PONG\r\n").unwrap();
        });
        let mut fleet = SessionFleet::new(
            vec![NodeSpec::parse(&format!("127.0.0.1:{port}")).unwrap()],
            "analyst".into(),
            "password".into(),
        )
        .unwrap();
        fleet.connect_seed().unwrap();
        assert!(fleet.auth_context(0, "other").is_err());
        assert!(fleet.auth_context(1, "analyst").is_err());
        assert_eq!(fleet.auth_context(0, "analyst").unwrap().user_id, 6001);
        assert!(matches!(fleet.call(0, &[b"PING"]), Ok(Reply::Simple(_))));
        assert!(
            fleet.auth_context(0, "analyst").is_err(),
            "re-AUTH may not inherit first socket binding"
        );
        peer.join().unwrap();
    }
}

#[cfg(test)]
mod qkp_policy_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn switching_to_qkp_discards_authenticated_plaintext_sessions_and_cache() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0_u8; 256];
            assert!(socket.read(&mut request).unwrap() > 0);
            socket.write_all(b"+OK\r\n").unwrap();
            // A policy change must drop the authenticated plaintext connection.
            assert_eq!(socket.read(&mut request).unwrap(), 0);
        });
        let mut fleet = SessionFleet::new(
            vec![NodeSpec {
                host: "127.0.0.1".into(),
                port,
            }],
            "analyst".into(),
            "password".into(),
        )
        .unwrap();
        fleet.connect_seed().unwrap();
        fleet.fed_cache = Some((unix_now(), json!({ "secret": true })));
        let fleet = fleet.with_qkp(Some(QkpClientConfig {
            identity_dir: "unused".into(),
            trusted_pubs: vec!["unused".into()],
            node_id: "client".into(),
            peer_pin: None,
        }));
        assert!(fleet.clients[0].is_none());
        assert!(fleet.fed_cache.is_none());
        peer.join().unwrap();
    }
}
