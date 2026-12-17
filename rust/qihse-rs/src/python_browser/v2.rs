//! Additive typed-v2 read contract. No legacy JSON conversion or raw keyspace access.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::contract::V1Failure;
use super::fleet::{api_error, AuthenticatedFleet, NodeSpec, SessionFleet};
use super::http::Response;
use super::webauthn::token_urlsafe;
use super::BrowserError;
use crate::controller::Reply;

#[derive(Debug, Serialize)]
pub struct ReadEnvelope<T: Serialize> {
    pub data: T,
    pub coverage: Coverage,
    pub errors: Vec<SourceError>,
}

#[derive(Debug, Serialize)]
pub struct Coverage {
    pub state: &'static str,
    pub attempted: Vec<usize>,
    pub answered: Vec<usize>,
    pub scope: &'static str,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SourceError {
    pub source: usize,
    pub seed: NodeSpec,
    pub error_class: String,
    pub message: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SeedStatus {
    pub source: usize,
    pub seed: NodeSpec,
    pub status: FederationStatus,
}

// shortcut: 16 explicit seeds per request; raise only with a deadline and paging contract.
const MAX_STATUS_SEEDS: usize = 16;
const STATUS_SCOPE: &str = "first 16 configured seeds at most; independent principal-bound reads, not a global snapshot; no continuation";

#[derive(Debug, Serialize)]
pub struct WhoAmI<'a> {
    pub username: &'a str,
    pub factor: u8,
    pub nodes: Vec<&'a NodeSpec>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationStatus {
    pub node_id: String,
    pub federation_state: FederationState,
    pub local_database: LocalDatabase,
    pub strong_namespaces_available: bool,
    pub eventual_namespaces_available: bool,
    pub pending_replication_events: u64,
    pub last_peer_contact_hlc: String,
    pub reconciliation_required: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FederationState {
    Connected,
    Degraded,
    Isolated,
    Recovering,
    Fenced,
    Maintenance,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalDatabase {
    ReadWrite,
    ReadOnly,
}

impl FederationStatus {
    fn valid(&self) -> bool {
        let id = self.node_id.as_bytes();
        let uuid = id.len() == 36
            && id.iter().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    *b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            });
        let hlc = self.last_peer_contact_hlc.as_str();
        let timestamp = hlc.split_once(':').is_some_and(|(physical, logical)| {
            !physical.is_empty()
                && physical.bytes().all(|b| b.is_ascii_digit())
                && physical.parse::<u64>().is_ok()
                && !logical.is_empty()
                && logical.bytes().all(|b| b.is_ascii_digit())
                && logical.parse::<u32>().is_ok()
        });
        uuid && (hlc == "none" || timestamp)
    }
}

// shortcut: one outstanding cursor per login and one seeded node per page; lift only with independent sockets.
const KEYS_SCOPE: &str = "one explicitly seeded node; authorized visible keys only; stable while engine projection is unchanged; not a fleet snapshot";
const MAX_PAGE: usize = 128;
const MAX_PAGE_BYTES: usize = 1024 * 1024;
// Native KV keys are bounded at 65,535 bytes; do not reject otherwise valid pages.
const MAX_KEY_BYTES: usize = 65_535;

#[derive(Debug, PartialEq, Eq)]
pub struct KeysQuery {
    pub pattern: String,
    pub node: usize,
    pub count: usize,
    pub cursor: Option<String>,
}

fn decode_field(raw: &str) -> Result<String, &'static str> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut input = raw.bytes();
    while let Some(byte) = input.next() {
        match byte {
            b'%' => {
                let hi = input.next().and_then(|b| (b as char).to_digit(16));
                let lo = input.next().and_then(|b| (b as char).to_digit(16));
                let (Some(hi), Some(lo)) = (hi, lo) else {
                    return Err("invalid query encoding");
                };
                bytes.push(((hi << 4) | lo) as u8);
            }
            b'+' => bytes.push(b' '),
            _ => bytes.push(byte),
        }
    }
    if bytes.iter().any(|b| *b == 0 || *b < 0x20 || *b == 0x7f) {
        return Err("invalid query encoding");
    }
    String::from_utf8(bytes).map_err(|_| "invalid query encoding")
}

impl KeysQuery {
    pub fn parse(raw: &str, seeds: usize) -> Result<Self, &'static str> {
        let mut fields = BTreeMap::new();
        if !raw.is_empty() {
            for part in raw.split('&') {
                let (name, value) = part.split_once('=').ok_or("empty query field")?;
                let name = decode_field(name)?;
                let value = decode_field(value)?;
                if !matches!(name.as_str(), "node" | "pattern" | "count" | "cursor") {
                    return Err("unknown query field");
                }
                if value.is_empty() {
                    return Err("empty query field");
                }
                if fields.insert(name, value).is_some() {
                    return Err("duplicate query field");
                }
            }
        }
        let node = fields
            .get("node")
            .ok_or("node required; fleet fanout unsupported")?;
        let count = fields.get("count").map(String::as_str).unwrap_or("100");
        let number = |s: &str| -> Option<usize> {
            (!s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s == "0" || !s.starts_with('0')))
            .then(|| s.parse::<usize>().ok())
            .flatten()
        };
        let node = number(node)
            .filter(|n| *n < seeds)
            .ok_or("node must identify a seeded node")?;
        let count = number(count)
            .filter(|n| (1..=MAX_PAGE).contains(n))
            .ok_or("count out of range")?;
        let pattern = fields.remove("pattern").unwrap_or_else(|| "*".into());
        if pattern.len() > 256 {
            return Err("pattern too long");
        }
        let cursor = fields.remove("cursor");
        if cursor.as_ref().is_some_and(|s| {
            s.len() != 43
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        }) {
            return Err("invalid cursor identifier");
        }
        Ok(Self {
            node,
            count,
            pattern,
            cursor,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeyQuery {
    pub node: usize,
    pub name: String,
}

impl KeyQuery {
    pub fn parse(raw: &str, seeds: usize) -> Result<Self, &'static str> {
        let mut fields = BTreeMap::new();
        for part in raw.split('&') {
            let (name, value) = part.split_once('=').ok_or("empty query field")?;
            let name = decode_field(name)?;
            let value = decode_field(value)?;
            if !matches!(name.as_str(), "node" | "name") {
                return Err("unknown query field");
            }
            if value.is_empty() {
                return Err("empty query field");
            }
            if fields.insert(name, value).is_some() {
                return Err("duplicate query field");
            }
        }
        let node = fields.get("node").ok_or("node required")?;
        if !node.bytes().all(|b| b.is_ascii_digit()) || (node.starts_with('0') && node != "0") {
            return Err("node must identify a seeded node");
        }
        let node = node
            .parse::<usize>()
            .ok()
            .filter(|n| *n < seeds)
            .ok_or("node must identify a seeded node")?;
        let name = fields.remove("name").ok_or("name required")?;
        if name.len() > 511 {
            return Err("name too long");
        }
        Ok(Self { node, name })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HashPageQuery {
    pub node: usize,
    pub name: String,
    pub count: usize,
    pub cursor: Option<String>,
}

impl HashPageQuery {
    pub fn parse(raw: &str, seeds: usize) -> Result<Self, &'static str> {
        if raw.len() > 1024 {
            return Err("query too long");
        }
        let mut fields = BTreeMap::new();
        for part in raw.split('&') {
            let (name, value) = part.split_once('=').ok_or("empty query field")?;
            let name = decode_field(name)?;
            let value = decode_field(value)?;
            if !matches!(name.as_str(), "node" | "name" | "count" | "cursor") {
                return Err("unknown query field");
            }
            if value.is_empty() {
                return Err("empty query field");
            }
            if fields.insert(name, value).is_some() {
                return Err("duplicate query field");
            }
        }
        let node = fields.remove("node").ok_or("node required")?;
        let number = |s: &str| -> Option<usize> {
            (!s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s == "0" || !s.starts_with('0')))
            .then(|| s.parse::<usize>().ok())
            .flatten()
        };
        let node = number(&node)
            .filter(|n| *n < seeds)
            .ok_or("node must identify a seeded node")?;
        let name = fields.remove("name").ok_or("name required")?;
        if name.len() > 511 {
            return Err("name too long");
        }
        let count = fields.remove("count").unwrap_or_else(|| "64".into());
        let count = number(&count)
            .filter(|n| (1..=64).contains(n))
            .ok_or("count out of range")?;
        let cursor = fields.remove("cursor");
        if cursor.as_ref().is_some_and(|s| {
            s.len() != 43
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        }) {
            return Err("invalid cursor identifier");
        }
        Ok(Self {
            node,
            name,
            count,
            cursor,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct NamespacePageQuery {
    pub node: usize,
    pub count: usize,
    pub cursor: Option<String>,
}

impl NamespacePageQuery {
    pub fn parse(raw: &str, seeds: usize) -> Result<Self, &'static str> {
        if raw.len() > 256 {
            return Err("query too long");
        }
        let mut fields = BTreeMap::new();
        for part in raw.split('&') {
            let (name, value) = part.split_once('=').ok_or("empty query field")?;
            let name = decode_field(name)?;
            let value = decode_field(value)?;
            if !matches!(name.as_str(), "node" | "count" | "cursor") {
                return Err("unknown query field");
            }
            if value.is_empty() || fields.insert(name, value).is_some() {
                return Err("duplicate or empty query field");
            }
        }
        let number = |s: &str| -> Option<usize> {
            (!s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s == "0" || !s.starts_with('0')))
            .then(|| s.parse().ok())
            .flatten()
        };
        let node = number(fields.get("node").ok_or("node required")?)
            .filter(|n| *n < seeds)
            .ok_or("node must identify a seeded node")?;
        let count = number(fields.get("count").map(String::as_str).unwrap_or("64"))
            .filter(|n| (1..=64).contains(n))
            .ok_or("count out of range")?;
        let cursor = fields.remove("cursor");
        if cursor.as_ref().is_some_and(|s| {
            s.len() != 43
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        }) {
            return Err("invalid cursor identifier");
        }
        Ok(Self {
            node,
            count,
            cursor,
        })
    }
}

const QKP_SCOPE: &str = "one explicitly seeded node; authenticated system-tenant INTROSPECTION QKP; not a fleet snapshot";

const CRL_SCOPE: &str = "one explicitly seeded node; authenticated system-tenant INTROSPECTION CRL; not a fleet snapshot";
const BUS_SCOPE: &str = "one explicitly seeded node; authenticated system-tenant INTROSPECTION BUS; not a fleet snapshot";

#[derive(Debug, Serialize)]
pub struct CrlState {
    pub entry_count: u64,
    pub configured: bool,
    pub failed: bool,
}

#[derive(Debug, Serialize)]
pub struct QkpCounters {
    pub server_negotiations_ok: u64,
    pub client_negotiations_ok: u64,
    pub negotiations_failed: u64,
    pub rejects_cleartext: u64,
    pub rejects_malformed: u64,
    pub rejects_identity: u64,
    pub rejects_crypto: u64,
    pub frames_sealed: u64,
    pub frames_unsealed: u64,
    pub unseal_failures: u64,
}

#[derive(Debug, Serialize)]
pub struct BusCounters {
    pub sent: u64,
    pub received: u64,
    pub pings_sent: u64,
    pub pongs_received: u64,
    pub slot_updates_received: u64,
    pub fail_notices_received: u64,
    pub nodes_marked_unhealthy: u64,
    pub group_updates_received: u64,
    pub group_acks_received: u64,
    pub signed_ops_accepted: u64,
    pub signed_ops_rejected: u64,
    pub unsigned_ops_refused: u64,
}

/// One original raw query field only; no lossy parsed-query fallback.
pub fn introspection_node(raw: &str, seeds: usize) -> Result<usize, &'static str> {
    if raw.len() > 32 {
        return Err("invalid introspection node query");
    }
    let (name, value) = raw.split_once('=').ok_or("node required")?;
    if decode_field(name)? != "node" {
        return Err("node required");
    }
    let value = decode_field(value)?;
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.starts_with('0') && value != "0")
    {
        return Err("node must identify a seeded node");
    }
    value
        .parse::<usize>()
        .ok()
        .filter(|n| *n < seeds)
        .ok_or("node must identify a seeded node")
}

pub fn qkp<F: AuthenticatedFleet>(fleet: &mut F, node: usize) -> Response {
    let seed = fleet.seeds()[node].clone();
    let parsed = fleet.call(node, &[b"INTROSPECTION", b"QKP"]).and_then(|reply| {
        let Reply::Array(values) = reply else {
            return Err(BrowserError::WrongReply("QKP counters"));
        };
        if values.len() != 10 {
            return Err(BrowserError::WrongReply("QKP counter count"));
        }
        let mut counters = [0u64; 10];
        for (dest, value) in counters.iter_mut().zip(values) {
            let Reply::Int(value) = value else {
                return Err(BrowserError::WrongReply("QKP counter integer"));
            };
            *dest = u64::try_from(value).map_err(|_| BrowserError::WrongReply("QKP counter sign"))?;
        }
        let [server_negotiations_ok, client_negotiations_ok, negotiations_failed,
            rejects_cleartext, rejects_malformed, rejects_identity, rejects_crypto,
            frames_sealed, frames_unsealed, unseal_failures] = counters;
        Ok(QkpCounters { server_negotiations_ok, client_negotiations_ok, negotiations_failed,
            rejects_cleartext, rejects_malformed, rejects_identity, rejects_crypto,
            frames_sealed, frames_unsealed, unseal_failures })
    });
    match parsed {
        Ok(data) => success(
            data,
            Coverage {
                state: "complete",
                attempted: vec![node],
                answered: vec![node],
                scope: QKP_SCOPE,
                next_cursor: None,
            },
        ),
        Err(error) => introspection_failure(
            node,
            seed,
            QKP_SCOPE,
            "seed QKP counters unavailable or invalid",
            error,
        ),
    }
}

pub fn bus<F: AuthenticatedFleet>(fleet: &mut F, node: usize) -> Response {
    let seed = fleet.seeds()[node].clone();
    let parsed = fleet.call(node, &[b"INTROSPECTION", b"BUS"]).and_then(|reply| {
        let Reply::Array(values) = reply else {
            return Err(BrowserError::WrongReply("BUS counters"));
        };
        if values.len() != 12 {
            return Err(BrowserError::WrongReply("BUS counter count"));
        }
        let mut counters = [0u64; 12];
        for (dest, value) in counters.iter_mut().zip(values) {
            let Reply::Int(value) = value else {
                return Err(BrowserError::WrongReply("BUS counter integer"));
            };
            *dest = u64::try_from(value).map_err(|_| BrowserError::WrongReply("BUS counter sign"))?;
        }
        let [sent, received, pings_sent, pongs_received, slot_updates_received,
            fail_notices_received, nodes_marked_unhealthy, group_updates_received,
            group_acks_received, signed_ops_accepted, signed_ops_rejected,
            unsigned_ops_refused] = counters;
        Ok(BusCounters { sent, received, pings_sent, pongs_received,
            slot_updates_received, fail_notices_received, nodes_marked_unhealthy,
            group_updates_received, group_acks_received, signed_ops_accepted,
            signed_ops_rejected, unsigned_ops_refused })
    });
    match parsed {
        Ok(data) => success(
            data,
            Coverage {
                state: "complete",
                attempted: vec![node],
                answered: vec![node],
                scope: BUS_SCOPE,
                next_cursor: None,
            },
        ),
        Err(error) => introspection_failure(
            node,
            seed,
            BUS_SCOPE,
            "seed BUS counters unavailable or invalid",
            error,
        ),
    }
}

pub fn crl<F: AuthenticatedFleet>(fleet: &mut F, node: usize) -> Response {
    let seed = fleet.seeds()[node].clone();
    let parsed = fleet
        .call(node, &[b"INTROSPECTION", b"CRL"])
        .and_then(|reply| {
            let Reply::Array(values) = reply else {
                return Err(BrowserError::WrongReply("CRL fields"));
            };
            let [Reply::Int(entry_count), Reply::Int(configured), Reply::Int(failed)] =
                <[Reply; 3]>::try_from(values)
                    .map_err(|_| BrowserError::WrongReply("CRL field count"))?
            else {
                return Err(BrowserError::WrongReply("CRL field types"));
            };
            let entry_count = u64::try_from(entry_count)
                .map_err(|_| BrowserError::WrongReply("CRL count sign"))?;
            if !matches!(configured, 0 | 1) || !matches!(failed, 0 | 1) {
                return Err(BrowserError::WrongReply("CRL boolean fields"));
            }
            Ok(CrlState {
                entry_count,
                configured: configured == 1,
                failed: failed == 1,
            })
        });
    match parsed {
        Ok(data) => success(
            data,
            Coverage {
                state: "complete",
                attempted: vec![node],
                answered: vec![node],
                scope: CRL_SCOPE,
                next_cursor: None,
            },
        ),
        Err(error) => introspection_failure(
            node,
            seed,
            CRL_SCOPE,
            "seed CRL state unavailable or invalid",
            error,
        ),
    }
}

fn introspection_failure(
    node: usize,
    seed: NodeSpec,
    scope: &'static str,
    message: &'static str,
    error: BrowserError,
) -> Response {
    let class = api_error(&error).error_class;
    let class = if matches!(class.as_str(), "NOPERM" | "NOAUTH" | "DOWN" | "UNREACHABLE") {
        class
    } else {
        "BRIDGE_CLIENT".into()
    };
    let status = match class.as_str() {
        "NOPERM" => 403,
        "NOAUTH" => 401,
        "BRIDGE_CLIENT" => 502,
        _ => 503,
    };
    Response::json(
        status,
        &serde_json::json!(ReadEnvelope {
            data: None::<serde_json::Value>,
            coverage: Coverage {
                state: "unknown",
                attempted: vec![node],
                answered: vec![],
                scope,
                next_cursor: None
            },
            errors: vec![SourceError {
                source: node,
                seed,
                error_class: class,
                message
            }],
        }),
    )
}

const KEY_SCOPE: &str = "one explicitly seeded node; principal-bound TYPE, TTL, GETRANGE; no record metadata or global snapshot";
const KEY_PREVIEW_BYTES: usize = 4096;

pub fn key<F: AuthenticatedFleet>(fleet: &mut F, query: KeyQuery) -> Response {
    let seed = fleet.seeds()[query.node].clone();
    let node = query.node;
    let name = query.name.as_bytes();
    let read = (|| -> Result<Option<(i64, Vec<u8>)>, BrowserError> {
        match fleet.call(node, &[b"TYPE", name])? {
            Reply::Simple(kind) if kind == "none" => return Ok(None),
            Reply::Simple(kind) if kind == "string" => {}
            _ => return Err(BrowserError::WrongReply("TYPE kind")),
        }
        let Reply::Int(ttl) = fleet.call(node, &[b"TTL", name])? else {
            return Err(BrowserError::WrongReply("TTL integer"));
        };
        if ttl < -1 {
            return Err(BrowserError::WrongReply("TTL after TYPE"));
        }
        let Reply::Bulk(preview) = fleet.call(node, &[b"GETRANGE", name, b"0", b"4095"])? else {
            return Err(BrowserError::WrongReply("GETRANGE bulk"));
        };
        if preview.len() > KEY_PREVIEW_BYTES {
            return Err(BrowserError::WrongReply("GETRANGE size"));
        }
        // GETRANGE encodes a later missing/denied read as an empty bulk; recheck
        // visibility rather than reporting the earlier TYPE on that path.
        match fleet.call(node, &[b"TYPE", name])? {
            Reply::Simple(kind) if kind == "string" => Ok(Some((ttl, preview))),
            Reply::Simple(kind) if kind == "none" => Ok(None),
            _ => Err(BrowserError::WrongReply("TYPE after GETRANGE")),
        }
    })();
    match read {
        Ok(value) => Response::json(200, &serde_json::json!(ReadEnvelope {
            data: value.map(|(ttl, preview)| serde_json::json!({
                "name": query.name, "source": node, "type": "string", "ttl": ttl,
                "preview": std::str::from_utf8(&preview).ok(),
                "preview_base64": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&preview),
                "truncated": preview.len() == KEY_PREVIEW_BYTES,
            })),
            coverage: Coverage { state: "complete", attempted: vec![node], answered: vec![node], scope: KEY_SCOPE, next_cursor: None },
            errors: Vec::<SourceError>::new(),
        })),
        Err(error) => {
            let class = api_error(&error).error_class;
            let class = if matches!(class.as_str(), "NOPERM" | "NOAUTH" | "DOWN" | "UNREACHABLE") { class } else { "BRIDGE_CLIENT".into() };
            let status = match class.as_str() { "NOPERM" => 403, "NOAUTH" => 401, "BRIDGE_CLIENT" => 502, _ => 503 };
            Response::json(status, &serde_json::json!(ReadEnvelope {
                data: None::<serde_json::Value>,
                coverage: Coverage { state: "unknown", attempted: vec![node], answered: vec![], scope: KEY_SCOPE, next_cursor: None },
                errors: vec![SourceError { source: node, seed, error_class: class, message: "seed key read unavailable or invalid" }],
            }))
        }
    }
}

#[derive(PartialEq, Eq)]
enum ScanKind {
    Keys(String),
    Hash(String),
    Set(String),
    Zset(String),
    List(String),
    Namespace,
}

pub struct PendingScan {
    pub node: usize,
    sid: String,
    principal: String,
    kind: ScanKind,
    count: usize,
    engine_cursor: String,
    token: String,
    expires: Instant,
}

const HASH_SCOPE: &str = "one explicitly seeded hash; authorized visible fields only; stable while engine projection is unchanged; not a fleet snapshot";
const SET_SCOPE: &str = "one explicitly seeded set; authorized visible members only; stable while engine projection is unchanged; not a fleet snapshot";
const ZSET_SCOPE: &str = "one explicitly seeded sorted set; authorized visible members in lexicographic member order, NOT score-rank order or a complete census; stable only while engine projection is unchanged";
// shortcut: native LSCAN serializes at most 1 MiB/1024 elements; raise only with a scalable authenticated iterator.
const LIST_SCOPE: &str = "one explicitly seeded list; positional authorized elements only within native 1 MiB/1024-element limit; not scalable list parity, a census, rank/metadata, or a mutation-stable snapshot";
pub type SetPageQuery = HashPageQuery;
pub type ZsetPageQuery = HashPageQuery;
pub type ListPageQuery = HashPageQuery;
const NAMESPACE_SCOPE: &str = "one explicitly seeded node; lexicographic authorized namespace view, stable only while engine projection is unchanged; NOT a global federation snapshot or complete fleet census";

#[derive(Debug, Serialize)]
struct NamespaceRecord {
    name: String,
    consistency: String,
    authority_uuid: String,
    local_authority: String,
    source: usize,
}

fn namespace_reply(
    reply: Reply,
    count: usize,
    node: usize,
) -> Result<(String, Vec<NamespaceRecord>), BrowserError> {
    let Reply::Array(mut parts) = reply else {
        return Err(BrowserError::WrongReply("NS.PAGE shape"));
    };
    if parts.len() != 2 {
        return Err(BrowserError::WrongReply("NS.PAGE shape"));
    }
    let Reply::Array(items) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("NS.PAGE records"));
    };
    let Reply::Bulk(raw_cursor) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("NS.PAGE cursor"));
    };
    let cursor = std::str::from_utf8(&raw_cursor)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && (*s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(BrowserError::WrongReply("NS.PAGE cursor"))?
        .to_string();
    if items.len() % 4 != 0 || items.len() / 4 > count || (cursor != "0" && items.is_empty()) {
        return Err(BrowserError::WrongReply("NS.PAGE record count"));
    }
    let field_count = items.len();
    let mut wire = 4
        + 1
        + cursor.len().to_string().len()
        + 2
        + cursor.len()
        + 2
        + 1
        + field_count.to_string().len()
        + 2;
    let mut decoded = 0usize;
    let mut records = Vec::with_capacity(items.len() / 4);
    let mut fields = items.into_iter();
    while let Some(Reply::Bulk(name)) = fields.next() {
        let (
            Some(Reply::Bulk(consistency)),
            Some(Reply::Bulk(authority)),
            Some(Reply::Bulk(local)),
        ) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(BrowserError::WrongReply("NS.PAGE fields"));
        };
        for bytes in [&name, &consistency, &authority, &local] {
            decoded = decoded.saturating_add(bytes.len());
            wire = wire.saturating_add(1 + bytes.len().to_string().len() + 2 + bytes.len() + 2);
        }
        if decoded > 64 * 1024 || wire > 64 * 1024 || name.is_empty() || name.len() > 63 {
            return Err(BrowserError::WrongReply("NS.PAGE bytes"));
        }
        let name = String::from_utf8(name).map_err(|_| BrowserError::WrongReply("NS.PAGE name"))?;
        if name.chars().any(char::is_control)
            || records
                .last()
                .is_some_and(|last: &NamespaceRecord| last.name.as_bytes() >= name.as_bytes())
        {
            return Err(BrowserError::WrongReply("NS.PAGE name"));
        }
        let consistency = std::str::from_utf8(&consistency)
            .map_err(|_| BrowserError::WrongReply("NS.PAGE consistency"))?;
        if !matches!(
            consistency,
            "LOCAL" | "EVENTUAL" | "CAUSAL" | "QUORUM" | "LINEARIZABLE"
        ) {
            return Err(BrowserError::WrongReply("NS.PAGE consistency"));
        }
        let authority_uuid = std::str::from_utf8(&authority)
            .map_err(|_| BrowserError::WrongReply("NS.PAGE UUID"))?;
        if authority_uuid.len() != 36
            || !authority_uuid.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            })
        {
            return Err(BrowserError::WrongReply("NS.PAGE UUID"));
        }
        let local_authority = std::str::from_utf8(&local)
            .map_err(|_| BrowserError::WrongReply("NS.PAGE authority"))?;
        if !matches!(local_authority, "local" | "federation")
            || (consistency == "LOCAL" && local_authority != "local")
        {
            return Err(BrowserError::WrongReply("NS.PAGE authority"));
        }
        records.push(NamespaceRecord {
            name,
            consistency: consistency.into(),
            authority_uuid: authority_uuid.into(),
            local_authority: local_authority.into(),
            source: node,
        });
    }
    if records.len() * 4 != field_count {
        return Err(BrowserError::WrongReply("NS.PAGE fields"));
    }
    Ok((cursor, records))
}

#[derive(Serialize)]
struct ScannedMember {
    member_base64: String,
    source: usize,
}

fn set_reply(
    reply: Reply,
    count: usize,
    node: usize,
) -> Result<(String, Vec<ScannedMember>), BrowserError> {
    let Reply::Array(mut parts) = reply else {
        return Err(BrowserError::WrongReply("SSCAN page"));
    };
    if parts.len() != 2 {
        return Err(BrowserError::WrongReply("SSCAN page"));
    }
    let Reply::Array(items) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("SSCAN members"));
    };
    let Reply::Bulk(cursor) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("SSCAN cursor"));
    };
    let cursor = std::str::from_utf8(&cursor)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && (*s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(BrowserError::WrongReply("SSCAN cursor"))?
        .to_string();
    if items.len() > count || (cursor != "0" && items.is_empty()) {
        return Err(BrowserError::WrongReply("SSCAN member count"));
    }
    // Include RESP array, bulk headers, cursor and CRLF overhead in the native wire cap.
    let mut wire = 4
        + 1
        + cursor.len().to_string().len()
        + 2
        + cursor.len()
        + 2
        + 1
        + items.len().to_string().len()
        + 2;
    let mut members = Vec::with_capacity(items.len());
    for item in items {
        let Reply::Bulk(bytes) = item else {
            return Err(BrowserError::WrongReply("SSCAN member bulk"));
        };
        wire = wire.saturating_add(1 + bytes.len().to_string().len() + 2 + bytes.len() + 2);
        if bytes.len() > 1024 || wire > 64 * 1024 {
            return Err(BrowserError::WrongReply("SSCAN page bytes"));
        }
        members.push(ScannedMember {
            member_base64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes),
            source: node,
        });
    }
    Ok((cursor, members))
}

#[derive(Serialize)]
struct ScannedListElement {
    element_base64: String,
    source: usize,
}

fn list_reply(
    reply: Reply,
    count: usize,
    node: usize,
) -> Result<(String, Vec<ScannedListElement>), BrowserError> {
    let Reply::Array(mut parts) = reply else {
        return Err(BrowserError::WrongReply("LSCAN page"));
    };
    if parts.len() != 2 {
        return Err(BrowserError::WrongReply("LSCAN page"));
    }
    let Reply::Array(items) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("LSCAN elements"));
    };
    let Reply::Bulk(cursor) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("LSCAN cursor"));
    };
    let cursor = std::str::from_utf8(&cursor)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && (*s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(BrowserError::WrongReply("LSCAN cursor"))?
        .to_string();
    if items.len() > count || (cursor != "0" && items.is_empty()) {
        return Err(BrowserError::WrongReply("LSCAN element count"));
    }
    // Validate the entire RESP frame before any element is returned to HTTP.
    let mut wire = 4
        + 1
        + cursor.len().to_string().len()
        + 2
        + cursor.len()
        + 2
        + 1
        + items.len().to_string().len()
        + 2;
    let mut elements = Vec::with_capacity(items.len());
    for item in items {
        let Reply::Bulk(bytes) = item else {
            return Err(BrowserError::WrongReply("LSCAN element bulk"));
        };
        wire = wire.saturating_add(1 + bytes.len().to_string().len() + 2 + bytes.len() + 2);
        if wire > 64 * 1024 {
            return Err(BrowserError::WrongReply("LSCAN page bytes"));
        }
        elements.push(ScannedListElement {
            element_base64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes),
            source: node,
        });
    }
    Ok((cursor, elements))
}

#[derive(Serialize)]
struct ScannedZsetMember {
    member_base64: String,
    score: String,
    source: usize,
}

fn valid_score(score: &str) -> bool {
    let bytes = score.as_bytes();
    let mut i = usize::from(bytes.first() == Some(&b'-'));
    if i == bytes.len() {
        return false;
    }
    if bytes[i] == b'0' {
        i += 1;
    } else if (b'1'..=b'9').contains(&bytes[i]) {
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == bytes.len() && score.parse::<f64>().is_ok_and(f64::is_finite)
}

fn zset_reply(
    reply: Reply,
    count: usize,
    node: usize,
) -> Result<(String, Vec<ScannedZsetMember>), BrowserError> {
    let Reply::Array(mut parts) = reply else {
        return Err(BrowserError::WrongReply("ZSCAN page"));
    };
    if parts.len() != 2 {
        return Err(BrowserError::WrongReply("ZSCAN page"));
    }
    let Reply::Array(items) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("ZSCAN pairs"));
    };
    let Reply::Bulk(cursor) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("ZSCAN cursor"));
    };
    let cursor = std::str::from_utf8(&cursor)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && (*s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(BrowserError::WrongReply("ZSCAN cursor"))?
        .to_string();
    if items.len() % 2 != 0 || items.len() > count * 2 || (cursor != "0" && items.is_empty()) {
        return Err(BrowserError::WrongReply("ZSCAN pair count"));
    }
    // Count both decoded payload and the full RESP envelope before emitting any pair.
    let mut wire = 4
        + 1
        + cursor.len().to_string().len()
        + 2
        + cursor.len()
        + 2
        + 1
        + items.len().to_string().len()
        + 2;
    let mut decoded = 0usize;
    let mut members = Vec::with_capacity(items.len() / 2);
    let mut pairs = items.into_iter();
    while let Some(member) = pairs.next() {
        let (Reply::Bulk(member), Some(Reply::Bulk(score))) = (member, pairs.next()) else {
            return Err(BrowserError::WrongReply("ZSCAN pair bulk"));
        };
        for bytes in [&member, &score] {
            decoded = decoded.saturating_add(bytes.len());
            wire = wire.saturating_add(1 + bytes.len().to_string().len() + 2 + bytes.len() + 2);
        }
        if member.is_empty()
            || member.len() > 1024
            || score.len() > 64
            || decoded > 64 * 1024
            || wire > 64 * 1024
        {
            return Err(BrowserError::WrongReply("ZSCAN page bytes"));
        }
        let score =
            std::str::from_utf8(&score).map_err(|_| BrowserError::WrongReply("ZSCAN score"))?;
        if !valid_score(score) {
            return Err(BrowserError::WrongReply("ZSCAN score"));
        }
        members.push(ScannedZsetMember {
            member_base64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(member),
            score: score.into(),
            source: node,
        });
    }
    Ok((cursor, members))
}

#[derive(Serialize)]
struct ScannedField {
    field_base64: String,
    value_base64: String,
    source: usize,
}

fn hash_reply(
    reply: Reply,
    count: usize,
    node: usize,
) -> Result<(String, Vec<ScannedField>), BrowserError> {
    let Reply::Array(mut parts) = reply else {
        return Err(BrowserError::WrongReply("HSCAN page"));
    };
    if parts.len() != 2 {
        return Err(BrowserError::WrongReply("HSCAN page"));
    }
    let Reply::Array(items) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("HSCAN pairs"));
    };
    let Reply::Bulk(cursor) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("HSCAN cursor"));
    };
    let cursor = std::str::from_utf8(&cursor)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && (*s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(BrowserError::WrongReply("HSCAN cursor"))?
        .to_string();
    if items.len() % 2 != 0 || items.len() > count * 2 || (cursor != "0" && items.is_empty()) {
        return Err(BrowserError::WrongReply("HSCAN pair count"));
    }
    let mut fields = Vec::with_capacity(items.len() / 2);
    let mut total = 0usize;
    let mut pairs = items.into_iter();
    while let Some(field) = pairs.next() {
        let (Reply::Bulk(field), Some(Reply::Bulk(value))) = (field, pairs.next()) else {
            return Err(BrowserError::WrongReply("HSCAN pair bulk"));
        };
        total = total
            .saturating_add(field.len())
            .saturating_add(value.len());
        if field.is_empty() || field.len() > 1024 || total > 64 * 1024 {
            return Err(BrowserError::WrongReply("HSCAN page bytes"));
        }
        fields.push(ScannedField {
            field_base64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&field),
            value_base64: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&value),
            source: node,
        });
    }
    Ok((cursor, fields))
}

#[derive(Serialize)]
struct ScannedKey {
    key: String,
    source: usize,
}

fn scan_reply(
    reply: Reply,
    count: usize,
    node: usize,
) -> Result<(String, Vec<ScannedKey>), BrowserError> {
    let Reply::Array(mut parts) = reply else {
        return Err(BrowserError::WrongReply("SCAN page"));
    };
    if parts.len() != 2 {
        return Err(BrowserError::WrongReply("SCAN page"));
    }
    let Reply::Array(items) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("SCAN page"));
    };
    let Reply::Bulk(cursor) = parts.pop().unwrap() else {
        return Err(BrowserError::WrongReply("SCAN cursor"));
    };
    let cursor = std::str::from_utf8(&cursor)
        .ok()
        .filter(|s| {
            !s.is_empty()
                && (*s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        })
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(BrowserError::WrongReply("SCAN cursor"))?
        .to_string();
    if items.len() > count || (cursor != "0" && items.is_empty()) {
        return Err(BrowserError::WrongReply("SCAN page size"));
    }
    let mut keys = Vec::with_capacity(items.len());
    let mut total_bytes = 0usize;
    for item in items {
        let Reply::Bulk(bytes) = item else {
            return Err(BrowserError::WrongReply("SCAN key"));
        };
        total_bytes = total_bytes.saturating_add(bytes.len());
        if bytes.len() > MAX_KEY_BYTES || total_bytes > MAX_PAGE_BYTES {
            return Err(BrowserError::WrongReply("SCAN page bytes"));
        }
        let key =
            String::from_utf8(bytes).map_err(|_| BrowserError::WrongReply("SCAN key encoding"))?;
        keys.push(ScannedKey { key, source: node });
    }
    Ok((cursor, keys))
}

type PageDecoder<T> = fn(Reply, usize, usize) -> Result<(String, Vec<T>), BrowserError>;

struct PageRequest<T> {
    node: usize,
    count: usize,
    cursor: Option<String>,
    kind: ScanKind,
    scope: &'static str,
    decode: PageDecoder<T>,
}

pub fn namespace_page(
    fleet: &mut SessionFleet,
    sid: &str,
    principal: &str,
    query: NamespacePageQuery,
) -> Response {
    page(
        fleet,
        sid,
        principal,
        PageRequest {
            node: query.node,
            count: query.count,
            cursor: query.cursor,
            kind: ScanKind::Namespace,
            scope: NAMESPACE_SCOPE,
            decode: namespace_reply,
        },
    )
}

pub fn keys(fleet: &mut SessionFleet, sid: &str, principal: &str, query: KeysQuery) -> Response {
    page(
        fleet,
        sid,
        principal,
        PageRequest {
            node: query.node,
            count: query.count,
            cursor: query.cursor,
            kind: ScanKind::Keys(query.pattern),
            scope: KEYS_SCOPE,
            decode: scan_reply,
        },
    )
}

pub fn hash_page(
    fleet: &mut SessionFleet,
    sid: &str,
    principal: &str,
    query: HashPageQuery,
) -> Response {
    page(
        fleet,
        sid,
        principal,
        PageRequest {
            node: query.node,
            count: query.count,
            cursor: query.cursor,
            kind: ScanKind::Hash(query.name),
            scope: HASH_SCOPE,
            decode: hash_reply,
        },
    )
}

pub fn zset_page(
    fleet: &mut SessionFleet,
    sid: &str,
    principal: &str,
    query: ZsetPageQuery,
) -> Response {
    page(
        fleet,
        sid,
        principal,
        PageRequest {
            node: query.node,
            count: query.count,
            cursor: query.cursor,
            kind: ScanKind::Zset(query.name),
            scope: ZSET_SCOPE,
            decode: zset_reply,
        },
    )
}

pub fn list_page(
    fleet: &mut SessionFleet,
    sid: &str,
    principal: &str,
    query: ListPageQuery,
) -> Response {
    page(
        fleet,
        sid,
        principal,
        PageRequest {
            node: query.node,
            count: query.count,
            cursor: query.cursor,
            kind: ScanKind::List(query.name),
            scope: LIST_SCOPE,
            decode: list_reply,
        },
    )
}

pub fn set_page(
    fleet: &mut SessionFleet,
    sid: &str,
    principal: &str,
    query: SetPageQuery,
) -> Response {
    page(
        fleet,
        sid,
        principal,
        PageRequest {
            node: query.node,
            count: query.count,
            cursor: query.cursor,
            kind: ScanKind::Set(query.name),
            scope: SET_SCOPE,
            decode: set_reply,
        },
    )
}

fn page<T: Serialize>(
    fleet: &mut SessionFleet,
    sid: &str,
    principal: &str,
    request: PageRequest<T>,
) -> Response {
    let PageRequest {
        node,
        count,
        cursor,
        kind,
        scope,
        decode,
    } = request;
    let seed = fleet.seeds()[node].clone();
    // An expired cursor has no live authority; a fresh scan may replace it, but
    // a caller presenting the expired token must still fail without a read.
    if cursor.is_none()
        && fleet
            .pending_scan
            .as_ref()
            .is_some_and(|scan| Instant::now() >= scan.expires)
    {
        fleet.pending_scan = None;
    }
    let pending = if cursor.is_some() {
        fleet.pending_scan.take()
    } else {
        None
    };
    let result = if let Some(token) = cursor.as_deref() {
        match pending {
            Some(scan)
                if scan.token == token
                    && scan.sid == sid
                    && scan.principal == principal
                    && scan.node == node
                    && scan.kind == kind
                    && scan.count == count
                    && Instant::now() < scan.expires =>
            {
                let count = count.to_string();
                match &kind {
                    ScanKind::Keys(pattern) => fleet.scan_continuation(
                        node,
                        &[
                            b"SCAN",
                            scan.engine_cursor.as_bytes(),
                            b"MATCH",
                            pattern.as_bytes(),
                            b"COUNT",
                            count.as_bytes(),
                        ],
                    ),
                    ScanKind::Namespace => fleet.scan_continuation(
                        node,
                        &[
                            b"FEDERATION",
                            b"NS.PAGE",
                            scan.engine_cursor.as_bytes(),
                            b"COUNT",
                            count.as_bytes(),
                        ],
                    ),
                    ScanKind::Hash(name)
                    | ScanKind::Set(name)
                    | ScanKind::Zset(name)
                    | ScanKind::List(name) => fleet.scan_continuation(
                        node,
                        &[
                            if matches!(kind, ScanKind::Set(_)) {
                                b"SSCAN"
                            } else if matches!(kind, ScanKind::Zset(_)) {
                                b"ZSCAN"
                            } else if matches!(kind, ScanKind::List(_)) {
                                b"LSCAN"
                            } else {
                                b"HSCAN"
                            },
                            name.as_bytes(),
                            scan.engine_cursor.as_bytes(),
                            b"COUNT",
                            count.as_bytes(),
                        ],
                    ),
                }
            }
            _ => {
                return V1Failure::new(400, "BAD_CURSOR", "cursor expired or invalid; restart")
                    .response()
            }
        }
    } else if fleet.pending_scan.is_some() {
        return V1Failure::new(
            400,
            "BAD_CURSOR",
            "finish pending cursor before starting another scan",
        )
        .response();
    } else {
        let count = count.to_string();
        match &kind {
            ScanKind::Keys(pattern) => fleet.call(
                node,
                &[
                    b"SCAN",
                    b"0",
                    b"MATCH",
                    pattern.as_bytes(),
                    b"COUNT",
                    count.as_bytes(),
                ],
            ),
            ScanKind::Namespace => fleet.call(
                node,
                &[b"FEDERATION", b"NS.PAGE", b"0", b"COUNT", count.as_bytes()],
            ),
            ScanKind::Hash(name)
            | ScanKind::Set(name)
            | ScanKind::Zset(name)
            | ScanKind::List(name) => fleet.call(
                node,
                &[
                    if matches!(kind, ScanKind::Set(_)) {
                        b"SSCAN"
                    } else if matches!(kind, ScanKind::Zset(_)) {
                        b"ZSCAN"
                    } else if matches!(kind, ScanKind::List(_)) {
                        b"LSCAN"
                    } else {
                        b"HSCAN"
                    },
                    name.as_bytes(),
                    b"0",
                    b"COUNT",
                    count.as_bytes(),
                ],
            ),
        }
    };
    let result = result.and_then(|reply| decode(reply, count, node));
    let (cursor, data) = match result {
        Ok(page) => page,
        Err(error) => {
            let class = api_error(&error).error_class;
            let class = if matches!(class.as_str(), "NOPERM" | "NOAUTH" | "DOWN" | "UNREACHABLE") {
                class
            } else {
                "BRIDGE_CLIENT".into()
            };
            let status = match class.as_str() {
                "NOPERM" => 403,
                "NOAUTH" => 401,
                "BRIDGE_CLIENT" => 502,
                _ => 503,
            };
            return Response::json(
                status,
                &serde_json::json!(ReadEnvelope {
                    data: None::<Vec<T>>,
                    coverage: Coverage {
                        state: "unknown",
                        attempted: vec![node],
                        answered: vec![],
                        scope,
                        next_cursor: None
                    },
                    errors: vec![SourceError {
                        source: node,
                        seed,
                        error_class: class,
                        message: "seed scan unavailable or invalidated"
                    }],
                }),
            );
        }
    };
    let next_cursor = if cursor == "0" {
        None
    } else {
        match token_urlsafe(32) {
            Ok(token) => {
                fleet.pending_scan = Some(PendingScan {
                    node,
                    sid: sid.into(),
                    principal: principal.into(),
                    kind,
                    count,
                    engine_cursor: cursor,
                    token: token.clone(),
                    expires: Instant::now() + Duration::from_secs(59),
                });
                Some(token)
            }
            Err(_) => return V1Failure::new(503, "UNREACHABLE", "cursor unavailable").response(),
        }
    };
    Response::json(
        200,
        &serde_json::json!(ReadEnvelope {
            data,
            coverage: Coverage {
                state: if next_cursor.is_some() {
                    "partial"
                } else {
                    "complete"
                },
                attempted: vec![node],
                answered: vec![node],
                scope,
                next_cursor
            },
            errors: Vec::<SourceError>::new(),
        }),
    )
}

pub fn whoami(username: &str, factor: u8, nodes: &[NodeSpec]) -> Response {
    let data = WhoAmI {
        username,
        factor,
        nodes: nodes.iter().collect(),
    };
    success(
        data,
        Coverage {
            state: "complete",
            attempted: vec![],
            answered: vec![],
            scope: "authenticated session and configured seeds only",
            next_cursor: None,
        },
    )
}

/// Independent reads only on configured seeds, with no topology-derived dial or
/// cross-seed substitution. A refusal on one seed cannot authorize another.
pub fn federation_status<F: AuthenticatedFleet>(fleet: &mut F) -> Response {
    let count = fleet.seeds().len();
    if count == 0 {
        return V1Failure::new(503, "UNREACHABLE", "no configured seed").response();
    }
    let mut data = Vec::new();
    let mut errors = Vec::new();
    let mut attempted = Vec::new();
    let mut answered = Vec::new();
    for node in 0..count.min(MAX_STATUS_SEEDS) {
        let seed = fleet.seeds()[node].clone();
        attempted.push(node);
        match fleet.call(node, &[b"FEDERATION", b"STATUS"]) {
            Ok(Reply::Bulk(bytes)) if bytes.len() <= 512 => {
                match serde_json::from_slice::<FederationStatus>(&bytes) {
                    Ok(status) if status.valid() => {
                        answered.push(node);
                        data.push(SeedStatus {
                            source: node,
                            seed,
                            status,
                        });
                    }
                    _ => errors.push(SourceError {
                        source: node,
                        seed,
                        error_class: "BRIDGE_CLIENT".into(),
                        message: "invalid FEDERATION STATUS reply",
                    }),
                }
            }
            Ok(_) => errors.push(SourceError {
                source: node,
                seed,
                error_class: "BRIDGE_CLIENT".into(),
                message: "invalid FEDERATION STATUS reply",
            }),
            Err(error) => {
                let class = api_error(&error).error_class;
                // Neither arbitrary server classes nor messages may echo
                // classified bytes into an error on another seed.
                let class =
                    if matches!(class.as_str(), "NOPERM" | "NOAUTH" | "DOWN" | "UNREACHABLE") {
                        class
                    } else {
                        "BRIDGE_CLIENT".into()
                    };
                errors.push(SourceError {
                    source: node,
                    seed,
                    error_class: class,
                    message: "seed status unavailable",
                });
            }
        }
    }
    let coverage = Coverage {
        state: if data.is_empty() {
            "unknown"
        } else if errors.is_empty() && count <= MAX_STATUS_SEEDS {
            "complete"
        } else {
            "partial"
        },
        attempted,
        answered,
        scope: STATUS_SCOPE,
        next_cursor: None,
    };
    let status = if data.is_empty() {
        if errors.iter().all(|error| error.error_class == "NOPERM") {
            403
        } else if errors.iter().all(|error| error.error_class == "NOAUTH") {
            401
        } else if errors
            .iter()
            .all(|error| error.error_class == "BRIDGE_CLIENT")
        {
            502
        } else {
            503
        }
    } else {
        200
    };
    Response::json(
        status,
        &serde_json::json!(ReadEnvelope {
            data: if data.is_empty() { None } else { Some(data) },
            coverage,
            errors,
        }),
    )
}

const GOSSIP_SCOPE: &str =
    "one explicit sender/boot pair on one configured seed; not a fleet census";

/// Canonical raw query only: one seeded index and two UUID36 identifiers.
pub fn gossip_query(raw: &str, seeds: usize) -> Result<(usize, String, String), &'static str> {
    if raw.len() > 96 {
        return Err("invalid gossip query");
    }
    let mut fields = raw.split('&');
    let node_field = fields.next().ok_or("node required")?;
    let sender_field = fields.next().ok_or("sender required")?;
    let boot_field = fields.next().ok_or("boot required")?;
    if fields.next().is_some() {
        return Err("invalid gossip query");
    }
    let node = introspection_node(node_field, seeds)?;
    let uuid = |field: &str, prefix: &str| -> Result<String, &'static str> {
        let value = field.strip_prefix(prefix).ok_or("invalid gossip query")?;
        let bytes = value.as_bytes();
        if bytes.len() != 36
            || !bytes.iter().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    *b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(b)
                }
            })
        {
            return Err("invalid gossip UUID");
        }
        Ok(value.to_owned())
    };
    Ok((
        node,
        uuid(sender_field, "sender=")?,
        uuid(boot_field, "boot=")?,
    ))
}

pub fn gossip_status<F: AuthenticatedFleet>(
    fleet: &mut F,
    node: usize,
    sender: &str,
    boot: &str,
) -> Response {
    let seed = fleet.seeds()[node].clone();
    match fleet.call(
        node,
        &[
            b"FEDERATION",
            b"GOSSIP.STATUS",
            sender.as_bytes(),
            boot.as_bytes(),
        ],
    ) {
        Ok(Reply::Int(sequence)) if sequence >= 0 => success(
            serde_json::json!({"highest_sequence": sequence}),
            Coverage {
                state: "complete",
                attempted: vec![node],
                answered: vec![node],
                scope: GOSSIP_SCOPE,
                next_cursor: None,
            },
        ),
        Ok(_) => introspection_failure(
            node,
            seed,
            GOSSIP_SCOPE,
            "invalid seed gossip status reply",
            BrowserError::WrongReply("gossip sequence"),
        ),
        Err(error) => introspection_failure(
            node,
            seed,
            GOSSIP_SCOPE,
            "seed gossip status unavailable",
            error,
        ),
    }
}

fn success<T: Serialize>(data: T, coverage: Coverage) -> Response {
    Response::json(
        200,
        &serde_json::json!(ReadEnvelope {
            data,
            coverage,
            errors: Vec::<SourceError>::new(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::super::BrowserError;
    use super::*;

    #[test]
    fn namespace_query_and_frame_are_strict() {
        assert_eq!(
            NamespacePageQuery::parse("%6eode=0&count=64", 1)
                .unwrap()
                .count,
            64
        );
        for raw in [
            "",
            "node=00",
            "node=1",
            "node=0&count=0",
            "node=0&count=65",
            "node=0&node=0",
            "node=0&%6eode=0",
            "node=0&name=x",
            "node=0&cursor=bad",
            "node=0&count=01",
            "node=%FF",
            "node=0&",
        ] {
            assert!(NamespacePageQuery::parse(raw, 1).is_err(), "accepted {raw}");
        }
        let page = |cursor: &[u8], fields: Vec<Reply>| {
            Reply::Array(vec![Reply::Bulk(cursor.to_vec()), Reply::Array(fields)])
        };
        let entry = |name: Vec<u8>, consistency: &[u8], uuid: &[u8], local: &[u8]| {
            vec![
                Reply::Bulk(name),
                Reply::Bulk(consistency.to_vec()),
                Reply::Bulk(uuid.to_vec()),
                Reply::Bulk(local.to_vec()),
            ]
        };
        let uuid = b"00000000-0000-0000-0000-000000000000";
        let valid = entry(b"public".to_vec(), b"LOCAL", uuid, b"local");
        let (cursor, rows) = namespace_reply(page(b"1", valid.clone()), 1, 0).unwrap();
        assert_eq!(cursor, "1");
        assert_eq!(rows[0].name, "public");
        assert_eq!(rows[0].source, 0);
        assert_eq!(rows[0].authority_uuid, std::str::from_utf8(uuid).unwrap());
        for malformed in [
            page(b"1", vec![]),
            page(b"01", valid.clone()),
            page(
                b"0",
                vec![
                    Reply::Int(1),
                    valid[1].clone(),
                    valid[2].clone(),
                    valid[3].clone(),
                ],
            ),
            page(b"0", valid[..3].to_vec()),
            page(b"0", [valid.clone(), valid.clone()].concat()),
            page(b"0", entry(vec![b'x'; 64], b"LOCAL", uuid, b"local")),
            page(b"0", entry(vec![0xff], b"LOCAL", uuid, b"local")),
            page(b"0", entry(b"bad\nname".to_vec(), b"LOCAL", uuid, b"local")),
            page(b"0", entry(b"public".to_vec(), b"INVALID", uuid, b"local")),
            page(
                b"0",
                entry(
                    b"public".to_vec(),
                    b"LOCAL",
                    b"00000000-0000-0000-0000-00000000000A",
                    b"local",
                ),
            ),
            page(
                b"0",
                entry(b"public".to_vec(), b"LOCAL", uuid, b"federation"),
            ),
            page(b"0", entry(b"public".to_vec(), b"EVENTUAL", uuid, b"other")),
            page(b"0", vec![valid.clone(); 64].concat()),
        ] {
            assert!(namespace_reply(malformed, 64, 0).is_err());
        }
        let large = entry(vec![b'x'; 65_536], b"EVENTUAL", uuid, b"federation");
        assert!(namespace_reply(page(b"0", large), 1, 0).is_err());
    }

    struct QkpMock {
        nodes: Vec<NodeSpec>,
        reply: Option<Result<Reply, BrowserError>>,
        subcommand: &'static [u8],
        calls: usize,
    }
    impl AuthenticatedFleet for QkpMock {
        fn seeds(&self) -> &[NodeSpec] {
            &self.nodes
        }
        fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
            assert_eq!(node, 0);
            assert_eq!(args, &[b"INTROSPECTION".as_slice(), self.subcommand]);
            self.calls += 1;
            self.reply.take().unwrap()
        }
        fn call_mutation(&mut self, _: usize, _: &[&[u8]]) -> Result<Reply, BrowserError> {
            panic!("QKP must not mutate")
        }
    }

    #[test]
    fn qkp_query_requires_one_explicit_canonical_seed() {
        assert_eq!(introspection_node("node=0", 1), Ok(0));
        assert_eq!(introspection_node("%6eode=%30", 1), Ok(0));
        for raw in [
            "",
            "node=",
            "node=00",
            "node=-1",
            "node=1",
            "node=0&node=0",
            "node=0&extra=x",
            "node=%ZZ",
            "node=%00",
            "NODE=0",
            "node=0#x",
            "node=0=0",
        ] {
            assert!(introspection_node(raw, 1).is_err(), "accepted {raw}");
        }
        assert!(introspection_node(&format!("node={}", "9".repeat(100)), 1).is_err());
    }

    #[test]
    fn qkp_reply_requires_exact_ten_nonnegative_integers_and_sanitizes_refusals() {
        let seed = NodeSpec {
            host: "127.0.0.1".into(),
            port: 7101,
        };
        let mock = |reply| QkpMock {
            nodes: vec![seed.clone()],
            reply: Some(reply),
            subcommand: b"QKP",
            calls: 0,
        };
        let valid = || Reply::Array((0..10).map(Reply::Int).collect());
        let mut ok = mock(Ok(valid()));
        let response = qkp(&mut ok, 0);
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["data"]["unseal_failures"], 9);
        assert_eq!(
            body(&response)["coverage"]["answered"],
            serde_json::json!([0])
        );
        assert_eq!(ok.calls, 1);
        for reply in [
            Reply::Array(vec![]),
            Reply::Array(vec![Reply::Int(0); 11]),
            Reply::Array(vec![Reply::Int(-1); 10]),
            Reply::Array(vec![Reply::Bulk(vec![b'x'; 4096]); 10]),
            Reply::Bulk(vec![b'x'; 4096]),
        ] {
            let mut malformed = mock(Ok(reply));
            let response = qkp(&mut malformed, 0);
            assert_eq!(response.status, 502);
            assert!(body(&response)["data"].is_null());
            assert_eq!(body(&response)["coverage"]["state"], "unknown");
        }
        let mut denied = mock(Err(BrowserError::Server {
            class: "NOPERM".into(),
            message: "SENTINEL".into(),
        }));
        let response = qkp(&mut denied, 0);
        assert_eq!(response.status, 403);
        assert!(body(&response)["data"].is_null());
        assert!(!String::from_utf8_lossy(&response.body).contains("SENTINEL"));
    }

    #[test]
    fn crl_requires_exact_unsigned_count_and_boolean_fields_without_leaking_refusals() {
        let mock = |reply| QkpMock {
            nodes: vec![NodeSpec {
                host: "127.0.0.1".into(),
                port: 7101,
            }],
            reply: Some(reply),
            subcommand: b"CRL",
            calls: 0,
        };
        let mut ok = mock(Ok(Reply::Array(vec![
            Reply::Int(7),
            Reply::Int(1),
            Reply::Int(0),
        ])));
        let response = crl(&mut ok, 0);
        assert_eq!(response.status, 200);
        assert_eq!(
            body(&response)["data"],
            serde_json::json!({"entry_count": 7, "configured": true, "failed": false})
        );
        assert_eq!(
            body(&response)["coverage"]["answered"],
            serde_json::json!([0])
        );
        assert_eq!(ok.calls, 1);
        for reply in [
            Reply::Array(vec![]),
            Reply::Array(vec![Reply::Int(0); 4]),
            Reply::Array(vec![Reply::Int(-1), Reply::Int(1), Reply::Int(0)]),
            Reply::Array(vec![Reply::Int(0), Reply::Int(2), Reply::Int(0)]),
            Reply::Array(vec![Reply::Int(0), Reply::Int(1), Reply::Int(-1)]),
            Reply::Array(vec![
                Reply::Bulk(b"0".to_vec()),
                Reply::Int(1),
                Reply::Int(0),
            ]),
            Reply::Bulk(vec![b'x'; 1024]),
        ] {
            let mut malformed = mock(Ok(reply));
            let response = crl(&mut malformed, 0);
            assert_eq!(response.status, 502);
            assert!(body(&response)["data"].is_null());
            assert_eq!(body(&response)["coverage"]["state"], "unknown");
            assert_eq!(
                body(&response)["coverage"]["answered"],
                serde_json::json!([])
            );
        }
        let mut denied = mock(Err(BrowserError::Server {
            class: "NOPERM".into(),
            message: "PRIVATE-SENTINEL".into(),
        }));
        let response = crl(&mut denied, 0);
        assert_eq!(response.status, 403);
        assert!(body(&response)["data"].is_null());
        assert!(!String::from_utf8_lossy(&response.body).contains("PRIVATE-SENTINEL"));
    }

    #[test]
    fn bus_requires_exact_twelve_nonnegative_integers_and_sanitizes_refusals() {
        let mock = |reply| QkpMock {
            nodes: vec![NodeSpec {
                host: "127.0.0.1".into(),
                port: 7101,
            }],
            reply: Some(reply),
            subcommand: b"BUS",
            calls: 0,
        };
        let mut ok = mock(Ok(Reply::Array((0..12).map(Reply::Int).collect())));
        let response = bus(&mut ok, 0);
        assert_eq!(response.status, 200);
        assert_eq!(
            body(&response)["data"],
            serde_json::json!({
                "sent": 0, "received": 1, "pings_sent": 2, "pongs_received": 3,
                "slot_updates_received": 4, "fail_notices_received": 5,
                "nodes_marked_unhealthy": 6, "group_updates_received": 7,
                "group_acks_received": 8, "signed_ops_accepted": 9,
                "signed_ops_rejected": 10, "unsigned_ops_refused": 11,
            })
        );
        assert_eq!(
            body(&response)["coverage"]["attempted"],
            serde_json::json!([0])
        );
        assert_eq!(
            body(&response)["coverage"]["answered"],
            serde_json::json!([0])
        );
        assert_eq!(ok.calls, 1);
        for reply in [
            Reply::Array(vec![]),
            Reply::Array(vec![Reply::Int(0); 11]),
            Reply::Array(vec![Reply::Int(0); 13]),
            Reply::Array(vec![Reply::Int(-1); 12]),
            Reply::Array(vec![Reply::Bulk(b"0".to_vec()); 12]),
            Reply::Bulk(vec![b'x'; 1024]),
        ] {
            let mut malformed = mock(Ok(reply));
            let response = bus(&mut malformed, 0);
            assert_eq!(response.status, 502);
            assert!(body(&response)["data"].is_null());
            assert_eq!(body(&response)["coverage"]["state"], "unknown");
            assert_eq!(
                body(&response)["coverage"]["answered"],
                serde_json::json!([])
            );
        }
        let mut denied = mock(Err(BrowserError::Server {
            class: "NOPERM".into(),
            message: "BUS-PRIVATE-SENTINEL".into(),
        }));
        let response = bus(&mut denied, 0);
        assert_eq!(response.status, 403);
        assert!(body(&response)["data"].is_null());
        assert!(!String::from_utf8_lossy(&response.body).contains("BUS-PRIVATE-SENTINEL"));
    }

    #[test]
    fn key_query_is_strict_on_original_encoded_fields() {
        assert_eq!(
            KeyQuery::parse("node=0&name=pub%3Awelcome", 1).unwrap(),
            KeyQuery {
                node: 0,
                name: "pub:welcome".into()
            }
        );
        for raw in [
            "",
            "node=0",
            "name=x",
            "node=0&name=",
            "node=00&name=x",
            "node=1&name=x",
            "node=0&name=x&name=y",
            "node=0&name=x&%6eame=y",
            "node=0&name=x&other=y",
            "node=0&name=%ZZ",
            "node=0&name=%FF",
            "node=0&name=%00",
            "node=0&name=x&",
            "node=0&name=x&flag",
        ] {
            assert!(KeyQuery::parse(raw, 1).is_err(), "accepted {raw}");
        }
        assert!(KeyQuery::parse(&format!("node=0&name={}", "x".repeat(512)), 1).is_err());
    }

    struct KeyMock {
        nodes: Vec<NodeSpec>,
        replies: Vec<Result<Reply, BrowserError>>,
        calls: usize,
    }
    impl AuthenticatedFleet for KeyMock {
        fn seeds(&self) -> &[NodeSpec] {
            &self.nodes
        }
        fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
            assert_eq!(node, 0);
            assert_eq!(args[1], b"sec:sci-only");
            assert_eq!(
                args[0],
                [b"TYPE".as_slice(), b"TTL", b"GETRANGE", b"TYPE"][self.calls]
            );
            let result = self.replies.remove(0);
            self.calls += 1;
            result
        }
        fn call_mutation(&mut self, _: usize, _: &[&[u8]]) -> Result<Reply, BrowserError> {
            panic!("read must not mutate")
        }
    }
    #[test]
    fn key_nil_denial_and_later_failure_never_disclose_metadata() {
        let mk = |replies| KeyMock {
            nodes: vec![NodeSpec {
                host: "127.0.0.1".into(),
                port: 7101,
            }],
            replies,
            calls: 0,
        };
        let query = || KeyQuery {
            node: 0,
            name: "sec:sci-only".into(),
        };
        let mut nil = mk(vec![Ok(Reply::Simple("none".into()))]);
        let response = key(&mut nil, query());
        assert_eq!(response.status, 200);
        assert!(body(&response)["data"].is_null());
        assert_eq!(nil.calls, 1);
        let denied = BrowserError::Server {
            class: "NOPERM".into(),
            message: "SENTINEL-VALUE-9174".into(),
        };
        let mut refused = mk(vec![Err(denied)]);
        let response = key(&mut refused, query());
        assert_eq!(response.status, 403);
        assert!(body(&response)["data"].is_null());
        assert!(!String::from_utf8_lossy(&response.body).contains("SENTINEL"));
        let mut later = mk(vec![
            Ok(Reply::Simple("string".into())),
            Ok(Reply::Int(-1)),
            Err(BrowserError::Server {
                class: "NOAUTH".into(),
                message: "SENTINEL-VALUE-9174".into(),
            }),
        ]);
        let response = key(&mut later, query());
        assert_eq!(response.status, 401);
        assert!(body(&response)["data"].is_null());
        assert!(!String::from_utf8_lossy(&response.body).contains("SENTINEL"));
        let mut ok = mk(vec![
            Ok(Reply::Simple("string".into())),
            Ok(Reply::Int(-1)),
            Ok(Reply::Bulk(b"visible".to_vec())),
            Ok(Reply::Simple("string".into())),
        ]);
        let response = key(&mut ok, query());
        assert_eq!(body(&response)["data"]["preview"], "visible");
        assert_eq!(body(&response)["data"]["preview_base64"], "dmlzaWJsZQ");
        assert_eq!(body(&response)["data"]["source"], 0);
        let mut binary = mk(vec![
            Ok(Reply::Simple("string".into())),
            Ok(Reply::Int(-1)),
            Ok(Reply::Bulk(vec![0xff, 0x00, 0x41])),
            Ok(Reply::Simple("string".into())),
        ]);
        let response = key(&mut binary, query());
        assert!(body(&response)["data"]["preview"].is_null());
        assert_eq!(body(&response)["data"]["preview_base64"], "_wBB");
        assert_eq!(
            body(&response)["coverage"]["answered"],
            serde_json::json!([0])
        );
        let mut reclassified = mk(vec![
            Ok(Reply::Simple("string".into())),
            Ok(Reply::Int(-1)),
            Ok(Reply::Bulk(Vec::new())),
            Ok(Reply::Simple("none".into())),
        ]);
        let response = key(&mut reclassified, query());
        assert_eq!(response.status, 200);
        assert!(body(&response)["data"].is_null());
    }

    #[test]
    fn keys_raw_query_rejects_ambiguity_before_legacy_lossy_parse() {
        let valid = KeysQuery::parse("node=0&count=1&pattern=pub%3A*", 2).unwrap();
        assert_eq!(
            (valid.node, valid.count, valid.pattern.as_str()),
            (0, 1, "pub:*")
        );
        for raw in [
            "",
            "pattern=*",
            "node=0&node=1",
            "node=0&%6eode=1",
            "node=0&node=",
            "node=0&extra=x",
            "node=0&",
            "node=0&flag",
            "node=0&pattern=%ZZ",
            "node=0&pattern=%FF",
            "node=0&pattern=%00",
            "node=01",
            "node=2",
            "node=-1",
            "node=0&count=0",
            "node=0&count=129",
            "node=0&count=1x",
            "node=0&cursor=invalid",
        ] {
            assert!(KeysQuery::parse(raw, 2).is_err(), "accepted {raw}");
        }
    }

    #[test]
    fn keys_scan_reply_rejects_unbounded_or_malformed_pages() {
        let page = |cursor: &[u8], keys: Vec<Reply>| {
            Reply::Array(vec![Reply::Bulk(cursor.to_vec()), Reply::Array(keys)])
        };
        assert!(scan_reply(page(b"7", vec![Reply::Bulk(b"pub:a".to_vec())]), 1, 0).is_ok());
        assert!(scan_reply(
            page(b"0", vec![Reply::Bulk(vec![b'x'; MAX_KEY_BYTES])]),
            1,
            0
        )
        .is_ok());
        assert!(scan_reply(
            page(b"0", vec![Reply::Bulk(vec![b'x'; MAX_KEY_BYTES + 1])]),
            1,
            0
        )
        .is_err());
        assert!(scan_reply(
            page(b"0", vec![Reply::Bulk(vec![b'x'; MAX_KEY_BYTES]); 17]),
            17,
            0
        )
        .is_err());
        for reply in [
            page(b"-1", vec![]),
            page(b"00", vec![Reply::Bulk(b"pub:a".to_vec())]),
            page(b"01", vec![Reply::Bulk(b"pub:a".to_vec())]),
            page(b"1", vec![]),
            page(
                b"2",
                vec![Reply::Bulk(b"a".to_vec()), Reply::Bulk(b"b".to_vec())],
            ),
            page(b"0", vec![Reply::Bulk(vec![0xff])]),
            page(
                b"0",
                vec![Reply::Error {
                    class: "NOPERM".into(),
                    message: "denied".into(),
                }],
            ),
        ] {
            assert!(scan_reply(reply, 1, 0).is_err());
        }
    }

    #[test]
    fn hash_page_query_and_exact_wire_shape_are_bounded() {
        let query = HashPageQuery::parse("%6eode=0&name=pub%3Ahash&count=1", 1).unwrap();
        assert_eq!(
            (query.node, query.name.as_str(), query.count),
            (0, "pub:hash", 1)
        );
        for raw in [
            "",
            "node=0",
            "name=x",
            "node=00&name=x",
            "node=1&name=x",
            "node=0&name=x&name=y",
            "node=0&name=x&%6eame=y",
            "node=0&name=x&other=y",
            "node=0&name=%FF",
            "node=0&name=%00",
            "node=0&name=x&count=0",
            "node=0&name=x&count=65",
            "node=0&name=x&count=01",
            "node=0&name=x&cursor=bad",
            "node=0&name=x&",
        ] {
            assert!(HashPageQuery::parse(raw, 1).is_err(), "accepted {raw}");
        }
        let page = |cursor: &[u8], pairs: Vec<Reply>| {
            Reply::Array(vec![Reply::Bulk(cursor.to_vec()), Reply::Array(pairs)])
        };
        let pair = vec![Reply::Bulk(b"a".to_vec()), Reply::Bulk(vec![0xff, 0x00])];
        let (_, fields) = hash_reply(page(b"7", pair.clone()), 1, 0).unwrap();
        assert_eq!(fields[0].field_base64, "YQ");
        assert_eq!(fields[0].value_base64, "_wA");
        for malformed in [
            page(b"1", vec![]),
            page(b"0", vec![Reply::Bulk(b"a".to_vec())]),
            page(b"0", [pair.clone(), pair.clone()].concat()),
            page(b"-1", pair.clone()),
            page(b"00", pair.clone()),
            page(b"01", pair.clone()),
            page(b"0", vec![Reply::Int(1), pair[1].clone()]),
            page(b"0", vec![Reply::Bulk(vec![b'x'; 1025]), pair[1].clone()]),
            page(
                b"0",
                vec![Reply::Bulk(b"a".to_vec()), Reply::Bulk(vec![b'x'; 65536])],
            ),
        ] {
            assert!(hash_reply(malformed, 1, 0).is_err());
        }
    }

    #[test]
    fn set_query_and_reply_are_byte_exact_and_fail_closed() {
        let query = SetPageQuery::parse("node=0&name=pub%3Aset&count=64", 1).unwrap();
        assert_eq!(
            (query.node, query.name.as_str(), query.count),
            (0, "pub:set", 64)
        );
        for raw in [
            "node=0",
            "node=00&name=x",
            "node=0&name=x&count=65",
            "node=0&name=x&name=y",
            "node=0&name=%FF",
            "node=0&name=x&cursor=bad",
        ] {
            assert!(SetPageQuery::parse(raw, 1).is_err(), "accepted {raw}");
        }
        let page = |cursor: &[u8], members: Vec<Reply>| {
            Reply::Array(vec![Reply::Bulk(cursor.to_vec()), Reply::Array(members)])
        };
        let member = Reply::Bulk(vec![0xff, 0, b'A']);
        let (cursor, members) = set_reply(page(b"42", vec![member.clone()]), 1, 0).unwrap();
        assert_eq!(cursor, "42");
        assert_eq!(members[0].member_base64, "_wBB");
        assert_eq!(members[0].source, 0);
        let (_, empty) = set_reply(page(b"0", vec![Reply::Bulk(vec![])]), 1, 0).unwrap();
        assert_eq!(empty[0].member_base64, "");
        for malformed in [
            page(b"-1", vec![member.clone()]),
            page(b"00", vec![member.clone()]),
            page(b"9223372036854775808", vec![member.clone()]),
            page(b"1", vec![]),
            page(b"0", vec![member.clone(), member.clone()]),
            page(b"0", vec![Reply::Int(1)]),
            page(b"0", vec![Reply::Bulk(vec![b'x'; 1025])]),
            Reply::Array(vec![Reply::Bulk(b"0".to_vec())]),
        ] {
            assert!(set_reply(malformed, 1, 0).is_err());
        }
        assert!(set_reply(page(b"0", vec![Reply::Bulk(vec![b'x'; 1024]); 64]), 64, 0).is_err());
    }

    #[test]
    fn list_page_query_and_reply_are_positional_byte_exact_and_fail_closed() {
        let query = ListPageQuery::parse("node=0&name=pub%3Alist&count=64", 1).unwrap();
        assert_eq!(
            (query.node, query.name.as_str(), query.count),
            (0, "pub:list", 64)
        );
        for raw in [
            "node=0",
            "node=00&name=x",
            "node=0&name=x&count=65",
            "node=0&name=x&name=y",
            "node=0&name=%FF",
            "node=0&name=x&cursor=bad",
        ] {
            assert!(ListPageQuery::parse(raw, 1).is_err(), "accepted {raw}");
        }
        let page = |cursor: &[u8], elements: Vec<Reply>| {
            Reply::Array(vec![Reply::Bulk(cursor.to_vec()), Reply::Array(elements)])
        };
        let element = Reply::Bulk(vec![0xff, 0, b'A']);
        let (cursor, elements) = list_reply(page(b"1", vec![element.clone()]), 1, 0).unwrap();
        assert_eq!(cursor, "1");
        assert_eq!(elements[0].element_base64, "_wBB");
        assert_eq!(elements[0].source, 0);
        for malformed in [
            page(b"-1", vec![element.clone()]),
            page(b"00", vec![element.clone()]),
            page(b"9223372036854775808", vec![element.clone()]),
            page(b"1", vec![]),
            page(b"0", vec![element.clone(), element.clone()]),
            page(b"0", vec![Reply::Int(1)]),
            page(b"0", vec![Reply::Bulk(vec![b'x'; 65536])]),
            Reply::Array(vec![Reply::Bulk(b"0".to_vec())]),
        ] {
            assert!(list_reply(malformed, 1, 0).is_err());
        }
        assert!(list_reply(page(b"0", vec![Reply::Bulk(vec![b'x'; 1024]); 64]), 64, 0).is_err());
    }

    #[test]
    fn zset_query_score_and_framed_page_are_strict() {
        assert_eq!(
            ZsetPageQuery::parse("node=0&name=pub%3Azset", 1)
                .unwrap()
                .count,
            64
        );
        for raw in [
            "node=0",
            "node=00&name=x",
            "node=0&name=x&count=65",
            "node=0&name=x&name=y",
            "node=0&name=x&cursor=bad",
        ] {
            assert!(ZsetPageQuery::parse(raw, 1).is_err());
        }
        for score in ["0", "-0", "1", "-12.5", "1e+12", "1.234E-5"] {
            assert!(valid_score(score), "{score}");
        }
        for score in [
            "", "NaN", "inf", "Infinity", "+1", "01", "1.", ".2", "1e", "1e999", "1 2",
        ] {
            assert!(!valid_score(score), "{score}");
        }
        let page = |cursor: &[u8], items: Vec<Reply>| {
            Reply::Array(vec![Reply::Bulk(cursor.to_vec()), Reply::Array(items)])
        };
        let pair = vec![
            Reply::Bulk(vec![0xff, 0, b'A']),
            Reply::Bulk(b"12.50".to_vec()),
        ];
        let (cursor, members) = zset_reply(page(b"2", pair.clone()), 1, 0).unwrap();
        assert_eq!(cursor, "2");
        assert_eq!(members[0].member_base64, "_wBB");
        assert_eq!(members[0].score, "12.50");
        for bad in [
            page(b"00", pair.clone()),
            page(b"1", vec![]),
            page(b"0", vec![pair[0].clone()]),
            page(b"0", [pair.clone(), pair.clone()].concat()),
            page(b"0", vec![Reply::Int(1), pair[1].clone()]),
            page(b"0", vec![Reply::Bulk(vec![b'x'; 1025]), pair[1].clone()]),
            page(b"0", vec![pair[0].clone(), Reply::Bulk(vec![b'1'; 65])]),
            page(b"0", vec![pair[0].clone(), Reply::Bulk(b"NaN".to_vec())]),
        ] {
            assert!(zset_reply(bad, 1, 0).is_err());
        }
        assert!(zset_reply(page(b"0", vec![pair; 64].concat()), 64, 0).is_ok());
        let large_pair = vec![Reply::Bulk(vec![b'x'; 1024]), Reply::Bulk(b"1".to_vec())];
        assert!(zset_reply(page(b"0", vec![large_pair; 64].concat()), 64, 0).is_err());
    }

    #[test]
    fn pending_cursor_blocks_legacy_scan_and_cannot_cross_identity_or_filter() {
        let mut fleet = SessionFleet::new(
            vec![NodeSpec {
                host: "127.0.0.1".into(),
                port: 1,
            }],
            "alice".into(),
            "password".into(),
        )
        .unwrap();
        let token = "a".repeat(43);
        let pending = || PendingScan {
            node: 0,
            sid: "session-a".into(),
            principal: "alice".into(),
            kind: ScanKind::Keys("pub:*".into()),
            count: 1,
            engine_cursor: "7".into(),
            token: token.clone(),
            expires: Instant::now() + Duration::from_secs(59),
        };
        fleet.pending_scan = Some(pending());
        assert!(fleet.call(0, &[b"SCAN", b"0"]).is_err());
        assert!(fleet.call(0, &[b"HSCAN", b"pub:hash", b"0"]).is_err());
        assert!(fleet.call(0, &[b"SSCAN", b"pub:set", b"0"]).is_err());
        assert!(fleet.call(0, &[b"ZSCAN", b"pub:zset", b"0"]).is_err());
        assert!(fleet.call(0, &[b"LSCAN", b"pub:list", b"0"]).is_err());
        assert!(fleet.call(0, &[b"FEDERATION", b"NS.PAGE", b"0"]).is_err());
        assert!(fleet.pending_scan.is_some());
        let hash = HashPageQuery::parse(&format!("node=0&name=pub:hash&count=1&cursor={token}"), 1)
            .unwrap();
        assert_eq!(
            hash_page(&mut fleet, "session-a", "alice", hash).status,
            400
        );
        assert!(fleet.pending_scan.is_none());
        fleet.pending_scan = Some(pending());
        let query = KeysQuery::parse("node=0&count=1&pattern=pub:*", 1).unwrap();
        assert_eq!(keys(&mut fleet, "session-a", "alice", query).status, 400);
        assert!(fleet.pending_scan.is_some());
        let query =
            KeysQuery::parse(&format!("node=0&count=1&pattern=pub:*&cursor={token}"), 1).unwrap();
        assert_eq!(keys(&mut fleet, "session-b", "alice", query).status, 400);
        assert!(fleet.pending_scan.is_none());
        fleet.pending_scan = Some(pending());
        let query =
            KeysQuery::parse(&format!("node=0&count=1&pattern=sec:*&cursor={token}"), 1).unwrap();
        assert_eq!(keys(&mut fleet, "session-a", "alice", query).status, 400);
        assert!(fleet.pending_scan.is_none());
        let mut expired = pending();
        expired.expires = Instant::now() - Duration::from_secs(1);
        fleet.pending_scan = Some(expired);
        let query =
            KeysQuery::parse(&format!("node=0&count=1&pattern=pub:*&cursor={token}"), 1).unwrap();
        assert_eq!(keys(&mut fleet, "session-a", "alice", query).status, 400);
        assert!(fleet.pending_scan.is_none());
        let mut hash_pending = pending();
        hash_pending.kind = ScanKind::Hash("pub:hash".into());
        fleet.pending_scan = Some(hash_pending);
        let keys_query = KeysQuery::parse(
            &format!("node=0&pattern=pub:hash&count=1&cursor={token}"),
            1,
        )
        .unwrap();
        assert_eq!(
            keys(&mut fleet, "session-a", "alice", keys_query).status,
            400
        );
        assert!(fleet.pending_scan.is_none());
        let mut set_pending = pending();
        set_pending.kind = ScanKind::Set("pub:set".into());
        fleet.pending_scan = Some(set_pending);
        let cross_kind =
            HashPageQuery::parse(&format!("node=0&name=pub:set&count=1&cursor={token}"), 1)
                .unwrap();
        assert_eq!(
            hash_page(&mut fleet, "session-a", "alice", cross_kind).status,
            400
        );
        assert!(fleet.pending_scan.is_none());
        let mut set_pending = pending();
        set_pending.kind = ScanKind::Set("pub:set".into());
        fleet.pending_scan = Some(set_pending);
        let cross_principal =
            SetPageQuery::parse(&format!("node=0&name=pub:set&count=1&cursor={token}"), 1).unwrap();
        assert_eq!(
            set_page(&mut fleet, "session-a", "bob", cross_principal).status,
            400
        );
        assert!(fleet.pending_scan.is_none());
        let mut list_pending = pending();
        list_pending.kind = ScanKind::List("pub:list".into());
        fleet.pending_scan = Some(list_pending);
        let cross_kind =
            SetPageQuery::parse(&format!("node=0&name=pub:list&count=1&cursor={token}"), 1)
                .unwrap();
        assert_eq!(
            set_page(&mut fleet, "session-a", "alice", cross_kind).status,
            400
        );
        assert!(fleet.pending_scan.is_none());
    }

    #[test]
    fn list_cursor_cannot_change_seed_or_resume_without_live_authenticated_socket() {
        let seeds = [1, 2].map(|port| NodeSpec {
            host: "127.0.0.1".into(),
            port,
        });
        let mut fleet =
            SessionFleet::new(seeds.to_vec(), "alice".into(), "password".into()).unwrap();
        let token = "a".repeat(43);
        let pending = || PendingScan {
            node: 0,
            sid: "session-a".into(),
            principal: "alice".into(),
            kind: ScanKind::List("pub:list".into()),
            count: 1,
            engine_cursor: "7".into(),
            token: token.clone(),
            expires: Instant::now() + Duration::from_secs(59),
        };
        fleet.pending_scan = Some(pending());
        let query =
            ListPageQuery::parse(&format!("node=1&name=pub:list&count=1&cursor={token}"), 2)
                .unwrap();
        assert_eq!(
            list_page(&mut fleet, "session-a", "alice", query).status,
            400
        );
        assert!(fleet.pending_scan.is_none());
        fleet.pending_scan = Some(pending());
        let query =
            ListPageQuery::parse(&format!("node=0&name=pub:list&count=1&cursor={token}"), 2)
                .unwrap();
        let refused = list_page(&mut fleet, "session-a", "alice", query);
        assert_eq!(refused.status, 503);
        assert!(body(&refused)["data"].is_null());
        assert_eq!(body(&refused)["coverage"]["state"], "unknown");
        assert!(fleet.pending_scan.is_none());
    }

    struct Mock {
        nodes: Vec<NodeSpec>,
        reply: Result<Reply, BrowserError>,
        calls: usize,
        replies: Vec<Result<Reply, BrowserError>>,
    }
    impl AuthenticatedFleet for Mock {
        fn seeds(&self) -> &[NodeSpec] {
            &self.nodes
        }
        fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
            assert_eq!(args, &[b"FEDERATION".as_slice(), b"STATUS".as_slice()]);
            self.calls += 1;
            match self.replies.get(node).unwrap_or(&self.reply) {
                Ok(Reply::Bulk(bytes)) => Ok(Reply::Bulk(bytes.clone())),
                Err(BrowserError::Server { class, message }) => Err(BrowserError::Server {
                    class: class.clone(),
                    message: message.clone(),
                }),
                _ => Ok(Reply::Simple("invalid".into())),
            }
        }
        fn call_mutation(&mut self, _: usize, _: &[&[u8]]) -> Result<Reply, BrowserError> {
            panic!("read must not mutate")
        }
    }
    fn mock(reply: Result<Reply, BrowserError>) -> Mock {
        Mock {
            nodes: vec![NodeSpec {
                host: "127.0.0.1".into(),
                port: 7101,
            }],
            reply,
            calls: 0,
            replies: vec![],
        }
    }
    fn body(response: &Response) -> serde_json::Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn typed_status_records_one_source_not_a_global_snapshot() {
        let mut fleet = mock(Ok(Reply::Bulk(br#"{"node_id":"00000000-0000-0000-0000-000000000000","federation_state":"connected","local_database":"read-write","strong_namespaces_available":true,"eventual_namespaces_available":false,"pending_replication_events":0,"last_peer_contact_hlc":"none","reconciliation_required":false}"#.to_vec())));
        let result = federation_status(&mut fleet);
        assert_eq!(result.status, 200);
        assert_eq!(
            body(&result)["data"][0]["status"]["federation_state"],
            "connected"
        );
        assert_eq!(body(&result)["data"][0]["seed"]["port"], 7101);
        assert_eq!(
            body(&result)["coverage"]["answered"],
            serde_json::json!([0])
        );
        assert_eq!(
            body(&result)["coverage"]["next_cursor"],
            serde_json::Value::Null
        );
        assert_eq!(fleet.calls, 1);
    }

    #[test]
    fn low_principal_refusal_never_discloses_payload_or_retries() {
        for class in ["NOPERM", "NOAUTH"] {
            let mut fleet = mock(Err(BrowserError::Server {
                class: class.into(),
                message: "system domain required".into(),
            }));
            let result = federation_status(&mut fleet);
            assert_eq!(result.status, if class == "NOPERM" { 403 } else { 401 });
            let json = body(&result);
            assert_eq!(json["errors"][0]["error_class"], class);
            assert_eq!(json["coverage"]["state"], "unknown");
            assert!(json["data"].is_null());
            assert_eq!(fleet.calls, 1);
        }
    }

    #[test]
    fn independent_seeds_report_partial_failure_and_bounded_fanout() {
        let valid = br#"{"node_id":"00000000-0000-0000-0000-000000000000","federation_state":"connected","local_database":"read-write","strong_namespaces_available":true,"eventual_namespaces_available":false,"pending_replication_events":0,"last_peer_contact_hlc":"none","reconciliation_required":false}"#;
        let mut fleet = mock(Ok(Reply::Bulk(valid.to_vec())));
        fleet.nodes = (0..18)
            .map(|idx| NodeSpec {
                host: "127.0.0.1".into(),
                port: 7101 + idx,
            })
            .collect();
        fleet.replies = vec![
            Err(BrowserError::Server {
                class: "NOPERM".into(),
                message: "SENTINEL-VALUE-9174".into(),
            }),
            Err(BrowserError::Server {
                class: "DOWN".into(),
                message: "private transport detail".into(),
            }),
            Ok(Reply::Bulk(valid.to_vec())),
        ];
        let result = federation_status(&mut fleet);
        let json = body(&result);
        assert_eq!(result.status, 200);
        assert_eq!(json["coverage"]["state"], "partial");
        assert_eq!(
            json["coverage"]["attempted"].as_array().unwrap().len(),
            MAX_STATUS_SEEDS
        );
        assert_eq!(
            json["coverage"]["answered"].as_array().unwrap().len(),
            MAX_STATUS_SEEDS - 2
        );
        assert_eq!(json["errors"][0]["source"], 0);
        assert_eq!(json["errors"][0]["seed"]["port"], 7101);
        assert_eq!(json["errors"][1]["error_class"], "DOWN");
        assert_eq!(json["data"][0]["source"], 2);
        assert_eq!(json["data"][0]["seed"]["port"], 7103);
        assert_eq!(fleet.calls, MAX_STATUS_SEEDS);
        assert!(!result
            .body
            .windows(b"SENTINEL".len())
            .any(|w| w == b"SENTINEL"));
        assert!(!String::from_utf8_lossy(&result.body).contains("private transport detail"));
    }

    #[test]
    fn status_identifiers_and_clocks_are_validated() {
        let valid = serde_json::json!({
            "node_id":"00000000-0000-0000-0000-000000000000", "federation_state":"connected",
            "local_database":"read-only", "strong_namespaces_available":true,
            "eventual_namespaces_available":false, "pending_replication_events":0,
            "last_peer_contact_hlc":"1:0", "reconciliation_required":false,
        });
        for (field, bad) in [
            ("node_id", "not-a-uuid"),
            ("last_peer_contact_hlc", "12:NaN"),
        ] {
            let mut reply = valid.clone();
            reply[field] = serde_json::json!(bad);
            let mut fleet = mock(Ok(Reply::Bulk(serde_json::to_vec(&reply).unwrap())));
            assert_eq!(federation_status(&mut fleet).status, 502, "{field}");
        }
    }

    #[test]
    fn malformed_or_extra_status_fields_fail_closed() {
        for bytes in [b"{}".as_slice(), b"{\"secret\":\"classified\"}".as_slice(), &[b'x'; 513][..],
            br#"{"node_id":"00000000-0000-0000-0000-000000000000","node_id":"00000000-0000-0000-0000-000000000000"}"#,
            br#"{"node_id":"00000000-0000-0000-0000-000000000000","federation_state":"unknown","local_database":"read-write","strong_namespaces_available":true,"eventual_namespaces_available":false,"pending_replication_events":0,"last_peer_contact_hlc":"none","reconciliation_required":false}"#,
        ] {
            let mut fleet = mock(Ok(Reply::Bulk(bytes.to_vec())));
            let result = federation_status(&mut fleet);
            assert_eq!(result.status, 502);
            assert!(!String::from_utf8_lossy(&result.body).contains("classified"));
        }
    }

    #[test]
    fn gossip_query_requires_canonical_bounded_single_seed() {
        let uuid = "00000000-0000-0000-0000-000000000000";
        let raw = format!("node=0&sender={uuid}&boot={uuid}");
        assert_eq!(
            gossip_query(&raw, 1).unwrap(),
            (0, uuid.into(), uuid.into())
        );
        for invalid in [
            "",
            "node=0",
            "node=1&sender=x&boot=x",
            "node=00&sender=x&boot=x",
            "node=0&sender=x&boot=x",
            "node=0&sender=x&sender=x&boot=x",
            "node=0&sender=x&boot=x&extra=1",
        ] {
            assert!(gossip_query(invalid, 1).is_err(), "accepted {invalid}");
        }
        assert!(gossip_query(&raw.replace("sender=", "boot="), 1).is_err());
        assert!(gossip_query(&raw.replace('0', "G"), 1).is_err());
    }

    #[test]
    fn gossip_status_is_one_principal_bound_integer_without_error_echo() {
        struct GossipMock(Result<Reply, BrowserError>);
        impl AuthenticatedFleet for GossipMock {
            fn seeds(&self) -> &[NodeSpec] {
                static SEEDS: std::sync::OnceLock<Vec<NodeSpec>> = std::sync::OnceLock::new();
                SEEDS.get_or_init(|| {
                    vec![NodeSpec {
                        host: "localhost".into(),
                        port: 7101,
                    }]
                })
            }
            fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
                assert_eq!(node, 0);
                assert_eq!(
                    args,
                    &[
                        b"FEDERATION".as_slice(),
                        b"GOSSIP.STATUS".as_slice(),
                        b"00000000-0000-0000-0000-000000000000".as_slice(),
                        b"00000000-0000-0000-0000-000000000000".as_slice()
                    ]
                );
                std::mem::replace(&mut self.0, Ok(Reply::Int(-1)))
            }
            fn call_mutation(&mut self, _: usize, _: &[&[u8]]) -> Result<Reply, BrowserError> {
                panic!("read must not mutate")
            }
        }
        let id = "00000000-0000-0000-0000-000000000000";
        let mut allowed = GossipMock(Ok(Reply::Int(42)));
        let response = gossip_status(&mut allowed, 0, id, id);
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["data"]["highest_sequence"], 42);
        assert_eq!(
            body(&response)["coverage"]["answered"],
            serde_json::json!([0])
        );
        for reply in [
            Ok(Reply::Int(-1)),
            Ok(Reply::Bulk(b"classified".to_vec())),
            Err(BrowserError::Server {
                class: "NOPERM".into(),
                message: "classified".into(),
            }),
        ] {
            let mut fleet = GossipMock(reply);
            let response = gossip_status(&mut fleet, 0, id, id);
            assert!(matches!(response.status, 403 | 502));
            assert!(body(&response)["data"].is_null());
            assert!(!String::from_utf8_lossy(&response.body).contains("classified"));
        }
    }
}
