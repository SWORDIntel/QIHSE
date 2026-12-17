//! Keyspace browsing over authenticated sessions
//! (`python/qihse/browser/keyspace.py`).
//!
//! The server's SCAN cursor belongs to the authenticated connection and
//! expires or invalidates when the store changes. Legacy browse consumes pages
//! up to its per-node limit and reports incomplete results when more remain.
//! Key metadata (TYPE/TTL/size) is fetched for the visible page only.
//!
//! Classification note: the server hides under-cleared keys entirely (the KV
//! read layer filters by principal before anything is returned). The browser
//! renders exactly what the session's principal is allowed to see and never
//! promises a classification column — per-key classification is not exposed
//! over RESP.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Value};

use super::fleet::{
    api_error, healthy_indices, lossy, moved_retarget, owner_for_key, reply_to_json, ApiError,
    AuthenticatedFleet,
};
use super::{BrowserError, MAX_KEYS_PER_NODE, PREVIEW_BYTES};
use crate::controller::Reply;

pub const PREVIEW_ELEMENTS: usize = 50;
// Must match the maximum SCAN COUNT in src/spinnaker/qihse_resp_engine.c.
const SERVER_KEYS_CAP: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub key: String,
    pub node: usize,
}

#[derive(Debug)]
pub struct KeyListing {
    pub keys: Vec<KeyEntry>,
    pub truncated: bool,
    pub node_errors: Vec<(usize, BrowserError)>,
}

impl KeyListing {
    pub fn to_json(&self) -> Value {
        json!({
            "keys": self.keys.iter().map(|k| json!({"key": k.key, "node": k.node})).collect::<Vec<_>>(),
            "truncated": self.truncated,
            "node_errors": self
                .node_errors
                .iter()
                .map(|(node, error)| json!({"node": node, "error": api_error(error)}))
                .collect::<Vec<_>>(),
        })
    }
}

/// List keys matching pattern. `node = None` fans out to all seeds and tags
/// each key with the node that returned it. Only keys returned by the
/// authenticated server are enumerated — no local classification/tenant
/// inference, and a refusal for the principal is an error, never `[]`.
pub fn browse<F: AuthenticatedFleet>(
    fleet: &mut F,
    pattern: &str,
    node: Option<usize>,
    limit: usize,
) -> Result<KeyListing, BrowserError> {
    if pattern.len() > 256 || limit == 0 || limit > MAX_KEYS_PER_NODE {
        return Err(BrowserError::BadArg("pattern or limit out of range".into()));
    }
    if let Some(node) = node {
        if node >= fleet.seeds().len() {
            return Err(BrowserError::BadArg("node is not seeded".into()));
        }
    }
    let mut listing = KeyListing {
        keys: Vec::new(),
        truncated: false,
        node_errors: Vec::new(),
    };
    for idx in 0..fleet.seeds().len() {
        if node.is_some() && node != Some(idx) {
            continue;
        }
        let count = limit.min(SERVER_KEYS_CAP).to_string();
        let mut cursor = "0".to_owned();
        let mut seen = 0;
        loop {
            let args: &[&[u8]] = &[
                b"SCAN",
                cursor.as_bytes(),
                b"MATCH",
                pattern.as_bytes(),
                b"COUNT",
                count.as_bytes(),
            ];
            let reply = if cursor == "0" {
                fleet.call(idx, args)
            } else {
                fleet.scan_continuation(idx, args)
            };
            let reply = match reply {
                Ok(reply) => reply,
                Err(error) if error.is_authoritative() => return Err(error),
                Err(error) => {
                    listing.truncated = true;
                    listing.node_errors.push((idx, error));
                    break;
                }
            };
            let Reply::Array(mut parts) = reply else {
                return Err(BrowserError::WrongReply("SCAN cursor and keys"));
            };
            if parts.len() != 2 {
                return Err(BrowserError::WrongReply("SCAN cursor and keys"));
            }
            let Reply::Array(items) = parts.pop().expect("two parts") else {
                return Err(BrowserError::WrongReply("SCAN keys array"));
            };
            let Reply::Bulk(next) = parts.pop().expect("two parts") else {
                return Err(BrowserError::WrongReply("SCAN cursor bulk"));
            };
            let next = std::str::from_utf8(&next)
                .ok()
                .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|text| text.parse::<i64>().ok())
                .filter(|value| *value >= 0)
                .ok_or(BrowserError::WrongReply("SCAN cursor"))?
                .to_string();
            if items.len() > limit.min(SERVER_KEYS_CAP) || (next != "0" && items.is_empty()) {
                return Err(BrowserError::WrongReply("SCAN page"));
            }
            for item in items {
                if !matches!(item, Reply::Bulk(_)) {
                    return Err(BrowserError::WrongReply("SCAN key bulk"));
                }
                if seen < limit {
                    listing.keys.push(KeyEntry {
                        key: lossy(&item),
                        node: idx,
                    });
                    seen += 1;
                } else {
                    listing.truncated = true;
                }
            }
            if next == "0" {
                break;
            }
            if seen == limit {
                listing.truncated = true;
                break;
            }
            cursor = next;
        }
    }
    listing.keys.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(listing)
}

/// Owner when known, else the first healthy seed, else the first seed. The
/// server's MOVED answer settles an unknown owner — the advertised address is
/// never dialed unless it is a seed.
fn route<F: AuthenticatedFleet>(fleet: &mut F, key: &str) -> usize {
    if let Some(idx) = owner_for_key(fleet, key) {
        return idx;
    }
    healthy_indices(fleet).first().copied().unwrap_or(0)
}

#[derive(Clone, Debug, Serialize)]
pub struct KeyMeta {
    pub key: String,
    pub node: usize,
    pub exists: bool,
    pub r#type: Option<String>,
    pub ttl: Option<i64>,
    pub size: Option<i64>,
    pub error: Option<ApiError>,
}

fn type_name(reply: &Reply) -> Result<String, BrowserError> {
    let name = match reply {
        Reply::Simple(name) => name.as_str(),
        Reply::Bulk(bytes) => {
            std::str::from_utf8(bytes).map_err(|_| BrowserError::WrongReply("TYPE text"))?
        }
        _ => return Err(BrowserError::WrongReply("TYPE text")),
    };
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_lowercase()) {
        return Err(BrowserError::WrongReply("TYPE text"));
    }
    Ok(name.to_owned())
}

fn size_command(type_name: &str) -> Option<&'static [u8]> {
    match type_name {
        "string" => Some(b"STRLEN"),
        "list" => Some(b"LLEN"),
        "hash" => Some(b"HLEN"),
        "set" => Some(b"SCARD"),
        "zset" => Some(b"ZCARD"),
        _ => None,
    }
}

/// TYPE/TTL/size for one key, routed to its owner when known. Each lookup is
/// server-authorized for the session's principal; a denial is an error, never
/// a missing key or an empty size.
pub fn key_meta<F: AuthenticatedFleet>(fleet: &mut F, key: &str) -> KeyMeta {
    let idx = route(fleet, key);
    let mut out = KeyMeta {
        key: key.into(),
        node: idx,
        exists: false,
        r#type: None,
        ttl: None,
        size: None,
        error: None,
    };
    let attempt = (|| -> Result<(), BrowserError> {
        let reply = fleet.call(idx, &[b"TYPE", key.as_bytes()])?;
        let type_name = type_name(&reply)?;
        out.r#type = Some(type_name.clone());
        out.exists = type_name != "none";
        if !out.exists {
            return Ok(());
        }
        let ttl = fleet.call(idx, &[b"TTL", key.as_bytes()])?;
        let Reply::Int(ttl) = ttl else {
            return Err(BrowserError::WrongReply("TTL integer"));
        };
        if ttl < -2 {
            return Err(BrowserError::WrongReply("TTL range"));
        }
        out.ttl = Some(ttl);
        if let Some(command) = size_command(&type_name) {
            let size = fleet.call(idx, &[command, key.as_bytes()])?;
            let Reply::Int(size) = size else {
                return Err(BrowserError::WrongReply("size integer"));
            };
            if size < 0 {
                return Err(BrowserError::WrongReply("size range"));
            }
            out.size = Some(size);
        }
        Ok(())
    })();
    if let Err(error) = attempt {
        // A later TTL/size refusal must not disclose an earlier TYPE result.
        out.exists = false;
        out.r#type = None;
        out.ttl = None;
        out.size = None;
        out.error = Some(api_error(&error));
    }
    out
}

#[derive(Clone, Debug, Serialize)]
pub struct FetchDetail {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    pub preview: Option<Value>,
    pub preview_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex_len: Option<usize>,
}

struct Fetched {
    node: usize,
    type_name: String,
    preview: Option<Value>,
    preview_kind: Option<&'static str>,
    truncated: bool,
    hex: Option<String>,
    hex_len: Option<usize>,
}

fn items_text(reply: &Reply, pairs: bool) -> Result<Vec<Value>, BrowserError> {
    let Reply::Array(items) = reply else {
        return Err(BrowserError::WrongReply("preview array"));
    };
    if items.len() > (if pairs { 2 * 1024 } else { 1024 }) || (pairs && items.len() % 2 != 0) {
        return Err(BrowserError::WrongReply("preview size or pair count"));
    }
    let mut bytes = 0usize;
    for item in items {
        let Reply::Bulk(value) = item else {
            return Err(BrowserError::WrongReply("preview bulk item"));
        };
        bytes = bytes.saturating_add(value.len());
        if bytes > 1024 * 1024 {
            return Err(BrowserError::WrongReply("preview exceeds byte limit"));
        }
    }
    Ok(items.iter().map(reply_to_json).collect())
}

fn pairs(items: Vec<Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let mut index = 0;
    while index + 1 < items.len() {
        out.push(Value::Array(vec![
            items[index].clone(),
            items[index + 1].clone(),
        ]));
        index += 2;
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn fetch_on<F: AuthenticatedFleet>(
    fleet: &mut F,
    idx: usize,
    key: &str,
) -> Result<Fetched, BrowserError> {
    let key_bytes = key.as_bytes();
    let reply = fleet.call(idx, &[b"TYPE", key_bytes])?;
    let type_name = type_name(&reply)?;
    let mut out = Fetched {
        node: idx,
        type_name: type_name.clone(),
        preview: None,
        preview_kind: None,
        truncated: false,
        hex: None,
        hex_len: None,
    };
    let last = (PREVIEW_ELEMENTS - 1).to_string();
    match type_name.as_str() {
        "string" => {
            let preview_end = (PREVIEW_BYTES - 1).to_string();
            let raw = fleet.call(idx, &[b"GETRANGE", key_bytes, b"0", preview_end.as_bytes()])?;
            let Reply::Bulk(bytes) = raw else {
                return Err(BrowserError::WrongReply("GETRANGE bulk preview"));
            };
            if bytes.len() > PREVIEW_BYTES {
                return Err(BrowserError::WrongReply("GETRANGE oversized preview"));
            }
            out.preview_kind = Some("text");
            out.truncated = bytes.len() >= PREVIEW_BYTES;
            out.preview = Some(Value::String(String::from_utf8_lossy(&bytes).into_owned()));
            let head = fleet.call(idx, &[b"GETRANGE", key_bytes, b"0", b"255"])?;
            let Reply::Bulk(head) = head else {
                return Err(BrowserError::WrongReply("GETRANGE bulk hex head"));
            };
            if head.len() > 256 {
                return Err(BrowserError::WrongReply("GETRANGE oversized hex head"));
            }
            out.hex_len = Some(head.len());
            out.hex = Some(hex(&head));
        }
        "list" => {
            let reply = fleet.call(idx, &[b"LRANGE", key_bytes, b"0", last.as_bytes()])?;
            let items = items_text(&reply, false)?;
            out.truncated = items.len() >= PREVIEW_ELEMENTS;
            out.preview_kind = Some("list");
            out.preview = Some(Value::Array(items));
        }
        "hash" => {
            let reply = fleet.call(idx, &[b"HGETALL", key_bytes])?;
            let mut values = pairs(items_text(&reply, true)?);
            values.truncate(PREVIEW_ELEMENTS);
            out.truncated = values.len() >= PREVIEW_ELEMENTS;
            out.preview_kind = Some("hash");
            out.preview = Some(Value::Array(values));
        }
        "set" => {
            let reply = fleet.call(idx, &[b"SMEMBERS", key_bytes])?;
            let mut items = items_text(&reply, false)?;
            items.truncate(PREVIEW_ELEMENTS);
            out.truncated = items.len() >= PREVIEW_ELEMENTS;
            out.preview_kind = Some("set");
            out.preview = Some(Value::Array(items));
        }
        "zset" => {
            let reply = fleet.call(
                idx,
                &[b"ZRANGE", key_bytes, b"0", last.as_bytes(), b"WITHSCORES"],
            )?;
            let mut values = pairs(items_text(&reply, true)?);
            values.truncate(PREVIEW_ELEMENTS);
            out.truncated = values.len() >= PREVIEW_ELEMENTS;
            out.preview_kind = Some("zset");
            out.preview = Some(Value::Array(values));
        }
        _ => {}
    }
    Ok(out)
}

fn apply_fetched(out: &mut FetchDetail, fetched: Fetched) {
    out.exists = fetched.type_name != "none";
    out.node = Some(fetched.node);
    out.r#type = Some(fetched.type_name);
    out.preview = fetched.preview;
    out.preview_kind = fetched.preview_kind.map(str::to_owned);
    out.truncated = Some(fetched.truncated);
    out.hex = fetched.hex;
    out.hex_len = fetched.hex_len;
}

/// Type-aware value preview (truncated). Routed to the slot owner; MOVED
/// re-targets once, and only ever to another SEEDED node.
pub fn fetch<F: AuthenticatedFleet>(fleet: &mut F, key: &str) -> FetchDetail {
    let mut out = FetchDetail {
        key: key.into(),
        error: None,
        exists: false,
        node: None,
        r#type: None,
        preview: None,
        preview_kind: None,
        truncated: None,
        hex: None,
        hex_len: None,
    };
    if key.is_empty() || key.len() > 512 {
        out.error = Some(ApiError {
            error_class: "BAD_ARG".into(),
            message: "name required (<= 512 bytes)".into(),
        });
        return out;
    }
    let idx = route(fleet, key);
    match fetch_on(fleet, idx, key) {
        Ok(fetched) => apply_fetched(&mut out, fetched),
        Err(BrowserError::Server { class, message }) if class == "MOVED" => {
            let target = moved_retarget(fleet.seeds(), &message);
            match target {
                Some(target) if target != idx => match fetch_on(fleet, target, key) {
                    Ok(fetched) => apply_fetched(&mut out, fetched),
                    Err(error) => out.error = Some(api_error(&error)),
                },
                _ => {
                    out.error = Some(ApiError {
                        error_class: "MOVED".into(),
                        message: "owner is not a seeded node".into(),
                    })
                }
            }
        }
        Err(error) => out.error = Some(api_error(&error)),
    }
    out
}

#[derive(Clone, Debug, Serialize)]
pub struct Family {
    pub prefix: String,
    pub count: usize,
    pub nodes: BTreeMap<String, usize>,
    pub sample: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Census {
    pub families: Vec<Family>,
    pub truncated: bool,
    pub total: usize,
    pub node_errors: Vec<Value>,
}

/// Prefix census over the WHOLE keyspace: every record family the session's
/// principal can see, grouped by first path segment, with per-node
/// distribution.
pub fn census<F: AuthenticatedFleet>(fleet: &mut F, limit: usize) -> Result<Census, BrowserError> {
    let listing = browse(fleet, "*", None, limit)?;
    let mut families: Vec<Family> = Vec::new();
    for entry in &listing.keys {
        let prefix = entry
            .key
            .split_once(':')
            .map(|(head, _)| head)
            .unwrap_or("(bare)");
        let position = families.iter().position(|family| family.prefix == prefix);
        let family = match position {
            Some(index) => &mut families[index],
            None => {
                families.push(Family {
                    prefix: prefix.to_owned(),
                    count: 0,
                    nodes: BTreeMap::new(),
                    sample: entry.key.clone(),
                });
                families.last_mut().expect("just pushed")
            }
        };
        family.count += 1;
        *family.nodes.entry(entry.node.to_string()).or_insert(0) += 1;
        if entry.key.len() < family.sample.len() {
            family.sample = entry.key.clone();
        }
    }
    // Stable: ties keep first-seen order, like Python's sorted(key=-count).
    families.sort_by_key(|family| std::cmp::Reverse(family.count));
    Ok(Census {
        families,
        truncated: listing.truncated,
        total: listing.keys.len(),
        node_errors: listing
            .node_errors
            .iter()
            .map(|(node, error)| json!({"node": node, "error": api_error(error)}))
            .collect(),
    })
}
