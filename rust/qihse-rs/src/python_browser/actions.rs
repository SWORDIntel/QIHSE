//! Guarded action allowlist — the ONLY mutations the bridge will dispatch
//! (`python/qihse/browser/actions.py`).
//!
//! Rules:
//!
//! * Allowlist, nothing else. No generic command passthrough, ever.
//! * Typed argument validation BEFORE dispatch; invalid = refused.
//! * The canonical command string is what the dialog shows, what the WebAuthn
//!   action challenge is bound to, and what gets dispatched — one string,
//!   impossible to diverge.
//! * MOVESLOTS targets must be SEEDED nodes (the bridge never induces a
//!   connection to an address the operator did not explicitly configure).
//! * The SERVER stays the authority: refusals are relayed as typed errors
//!   (NOPERM/...), success is never fabricated.
//! * Action log lines carry the principal and the canonical command — never
//!   key values, previews, or credentials.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::Serialize;
use serde_json::{json, Value};

use super::fleet::{api_error, reply_to_json, ApiError, AuthenticatedFleet, NodeSpec};
use super::BrowserError;

pub const FEDERATION_STATES: [&str; 6] = [
    "CONNECTED",
    "DEGRADED",
    "ISOLATED",
    "RECOVERING",
    "FENCED",
    "MAINTENANCE",
];
pub const TRUST_STATES: [&str; 6] = [
    "UNKNOWN",
    "TRUSTED",
    "TRUSTED_DEGRADED",
    "LOCAL_ONLY",
    "QUARANTINED",
    "REVOKED",
];
pub const CONSISTENCY_CLASSES: [&str; 5] =
    ["LOCAL", "EVENTUAL", "CAUSAL", "QUORUM", "LINEARIZABLE"];
const LEGACY_TRUST_STATES: [&str; 3] = ["PENDING", "APPROVED", "REVOKED"];

// The deliberate escape hatch ("control surfaces if they're ever needed"): a
// file on the BRIDGE HOST (never reachable from the browser) in which the
// operator pre-declares additional commands. Each still goes through typed
// validation, the command-bound YubiKey touch, and the audit log — this is a
// configured allowlist extension, not a command proxy. SHUTDOWN is refused
// here on purpose: keep fatal controls on the console, not behind a touch.
const FORBIDDEN_EXTRA: [&str; 5] = ["SHUTDOWN", "DEBUG", "CONFIG", "FLUSHALL", "FLUSHDB"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionError {
    pub code: &'static str,
    pub message: String,
}

impl ActionError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ActionError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    Int(i64),
    Text(String),
    Bool(bool),
}

pub type ActionArgs = BTreeMap<String, Arg>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAction {
    pub canonical: String,
    pub wire: Vec<String>,
}

fn int_arg(args: &ActionArgs, name: &str, lo: i64, hi: i64) -> Result<i64, ActionError> {
    match args.get(name) {
        Some(Arg::Int(n)) if (lo..=hi).contains(n) => Ok(*n),
        Some(Arg::Int(_)) => Err(ActionError::new(
            "BAD_ARG",
            format!("{name} out of range [{lo},{hi}]"),
        )),
        _ => Err(ActionError::new(
            "BAD_ARG",
            format!("{name} must be an integer"),
        )),
    }
}

fn str_arg(args: &ActionArgs, name: &str, max_len: usize) -> Result<String, ActionError> {
    match args.get(name) {
        Some(Arg::Text(s))
            if !s.is_empty() && s.len() <= max_len && !s.chars().any(char::is_control) =>
        {
            Ok(s.clone())
        }
        _ => Err(ActionError::new(
            "BAD_ARG",
            format!("{name} must be a non-empty string (<= {max_len} UTF-8 bytes, no controls)"),
        )),
    }
}

fn enum_arg<A: AsRef<str>>(
    args: &ActionArgs,
    name: &str,
    allowed: &[A],
) -> Result<String, ActionError> {
    let value = str_arg(args, name, 32)?.to_uppercase();
    if allowed.iter().any(|candidate| candidate.as_ref() == value) {
        Ok(value)
    } else {
        let mut sorted: Vec<&str> = allowed.iter().map(AsRef::as_ref).collect();
        sorted.sort_unstable();
        Err(ActionError::new(
            "BAD_ARG",
            format!("{name} must be one of [{}]", sorted.join(", ")),
        ))
    }
}

fn hex32(args: &ActionArgs, name: &str) -> Result<String, ActionError> {
    let value = str_arg(args, name, 32)?;
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ActionError::new(
            "BAD_ARG",
            format!("{name} has an invalid format"),
        ));
    }
    Ok(value.to_ascii_lowercase())
}

fn uuid36(args: &ActionArgs, name: &str) -> Result<String, ActionError> {
    let value = str_arg(args, name, 36)?;
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
    {
        return Err(ActionError::new(
            "BAD_ARG",
            format!("{name} must be a canonical UUID36"),
        ));
    }
    Ok(value)
}

fn decimal_arg(args: &ActionArgs, name: &str, lo: u64, hi: u64) -> Result<String, ActionError> {
    let number = match args.get(name) {
        Some(Arg::Text(s))
            if !s.is_empty()
                && s.len() <= 20
                && !s.starts_with('0')
                && s.bytes().all(|b| b.is_ascii_digit()) =>
        {
            s.parse::<u64>().ok()
        }
        _ => None,
    };
    match number {
        Some(n) if (lo..=hi).contains(&n) => Ok(n.to_string()),
        _ => Err(ActionError::new(
            "BAD_ARG",
            format!("{name} must be a decimal integer in [{lo},{hi}]"),
        )),
    }
}

fn target_seeded(seeds: &[NodeSpec], args: &ActionArgs) -> Result<String, ActionError> {
    let target = str_arg(args, "target", 258)?;
    let spec = NodeSpec::parse(&target)
        .map_err(|_| ActionError::new("BAD_ARG", "target must be host:port"))?;
    if super::fleet::spec_for_addr(seeds, &spec.host, spec.port).is_none() {
        return Err(ActionError::new(
            "BAD_ARG",
            format!(
                "target {target} is not a seeded node (the bridge only acts on explicitly configured nodes)"
            ),
        ));
    }
    Ok(target)
}

type Builder = fn(&[NodeSpec], &ActionArgs) -> Result<PreparedAction, ActionError>;

fn finish(wire: Vec<String>) -> Result<PreparedAction, ActionError> {
    if wire.iter().any(|arg| arg.chars().any(char::is_control)) {
        return Err(ActionError::new("BAD_ARG", "unsafe command argument"));
    }
    let canonical = wire.join(" ");
    Ok(PreparedAction { canonical, wire })
}

fn b_moveslots(seeds: &[NodeSpec], args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let first = int_arg(args, "first", 0, 16_383)?;
    let last = int_arg(args, "last", 0, 16_383)?;
    if first > last {
        return Err(ActionError::new("BAD_ARG", "first must be <= last"));
    }
    let target = target_seeded(seeds, args)?;
    finish(vec![
        "CLUSTER".into(),
        "MOVESLOTS".into(),
        format!("{first}-{last}"),
        target,
    ])
}

fn uuid_command(sub: &'static str, args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let uuid = uuid36(args, "uuid")?;
    let mut wire = vec!["FEDERATION".into(), sub.into(), uuid];
    if sub == "NODE.APPROVE" && args.contains_key("enrollment_epoch") {
        wire.push(decimal_arg(args, "enrollment_epoch", 1, i64::MAX as u64)?);
    }
    finish(wire)
}

fn lease_command(sub: &'static str, args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let lease = uuid36(args, "lease_id")?;
    let mut wire = vec!["FEDERATION".into(), sub.into(), lease];
    if sub == "LEASE.RENEW" {
        wire.push(int_arg(args, "ttl_ms", 1, 86_400_000)?.to_string());
        wire.push(decimal_arg(args, "expected_generation", 1, u64::MAX - 1)?);
    }
    finish(wire)
}

fn b_trust_set(_: &[NodeSpec], args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let uuid = uuid36(args, "uuid")?;
    let state = str_arg(args, "state", 32)?;
    if !TRUST_STATES.contains(&state.as_str()) {
        return Err(ActionError::new(
            "BAD_ARG",
            "state must be an uppercase trust state",
        ));
    }
    let result = str_arg(args, "result", 63)?;
    if !result
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" ., _:-".contains(&b))
    {
        return Err(ActionError::new("BAD_ARG", "result has an invalid format"));
    }
    finish(vec![
        "FEDERATION".into(),
        "TRUST.SET".into(),
        uuid,
        state,
        result,
    ])
}

fn b_fed_state(_: &[NodeSpec], args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let state = str_arg(args, "state", 32)?;
    if !FEDERATION_STATES.contains(&state.to_ascii_uppercase().as_str()) {
        return Err(ActionError::new("BAD_ARG", "invalid federation state"));
    }
    finish(vec!["FEDERATION".into(), "STATE".into(), state])
}

fn b_bgsave(_: &[NodeSpec], _: &ActionArgs) -> Result<PreparedAction, ActionError> {
    finish(vec!["BGSAVE".into()])
}

fn b_ns_register(_: &[NodeSpec], args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let name = str_arg(args, "name", 63)?;
    let class = str_arg(args, "class", 32)?;
    if !CONSISTENCY_CLASSES.contains(&class.as_str()) {
        return Err(ActionError::new(
            "BAD_ARG",
            "class must be an uppercase consistency class",
        ));
    }
    finish(vec!["FEDERATION".into(), "NS.REGISTER".into(), name, class])
}

fn b_ns_unregister(_: &[NodeSpec], args: &ActionArgs) -> Result<PreparedAction, ActionError> {
    let name = str_arg(args, "name", 63)?;
    finish(vec!["FEDERATION".into(), "NS.UNREGISTER".into(), name])
}

// Legacy Python's bounds count characters, not UTF-8 bytes. Keep the C-facing
// frozen v1 builders above separate: their wire constraints are different.
fn legacy_text(args: &ActionArgs, name: &str, max: usize) -> Result<String, ActionError> {
    match args.get(name) {
        Some(Arg::Text(text))
            if !text.is_empty()
                && text.chars().count() <= max
                && !text.chars().any(char::is_control) =>
        {
            Ok(text.clone())
        }
        _ => Err(ActionError::new(
            "BAD_ARG",
            format!("{name} must be a non-empty string (<= {max} chars)"),
        )),
    }
}

fn legacy_enum<A: AsRef<str>>(
    args: &ActionArgs,
    name: &str,
    allowed: &[A],
) -> Result<String, ActionError> {
    let value = legacy_text(args, name, 32)?.to_uppercase();
    if allowed.iter().any(|candidate| candidate.as_ref() == value) {
        Ok(value)
    } else {
        Err(ActionError::new(
            "BAD_ARG",
            format!("{name} has an invalid value"),
        ))
    }
}

fn legacy_uuid(args: &ActionArgs) -> Result<String, ActionError> {
    let uuid = legacy_text(args, "uuid", 32)?;
    if uuid.len() != 32 || !uuid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ActionError::new("BAD_ARG", "uuid has an invalid format"));
    }
    Ok(uuid.to_ascii_lowercase())
}

fn legacy_prepare(
    seeds: &[NodeSpec],
    name: &str,
    args: &ActionArgs,
) -> Result<PreparedAction, ActionError> {
    let prefix = |sub: &str| vec!["FEDERATION".into(), sub.into()];
    match name {
        "trust_set" => {
            let mut wire = prefix("TRUST.SET");
            wire.extend([
                legacy_uuid(args)?,
                legacy_enum(args, "state", &LEGACY_TRUST_STATES)?,
                legacy_text(args, "result", 64)?,
            ]);
            finish(wire)
        }
        "node_approve" | "node_revoke" => {
            let mut wire = prefix(if name == "node_approve" {
                "NODE.APPROVE"
            } else {
                "NODE.REVOKE"
            });
            wire.push(legacy_uuid(args)?);
            finish(wire)
        }
        "lease_release" | "lease_renew" => {
            let mut wire = prefix(if name == "lease_release" {
                "LEASE.RELEASE"
            } else {
                "LEASE.RENEW"
            });
            wire.push(legacy_text(args, "lease_id", 256)?);
            if name == "lease_renew" {
                wire.push(int_arg(args, "ttl_ms", 1, 86_400_000)?.to_string());
                let generation = legacy_text(args, "expected_generation", 20)?;
                if generation.starts_with('0')
                    || !generation.bytes().all(|b| b.is_ascii_digit())
                    || !matches!(generation.parse::<u64>(), Ok(1..=u64::MAX))
                    || generation == u64::MAX.to_string()
                {
                    return Err(ActionError::new("BAD_ARG", "invalid lease renewal bounds"));
                }
                wire.push(generation);
            }
            finish(wire)
        }
        "fed_state" => finish(vec![
            "FEDERATION".into(),
            "STATE".into(),
            legacy_enum(args, "state", &FEDERATION_STATES)?,
        ]),
        "ns_register" => finish(vec![
            "FEDERATION".into(),
            "NS.REGISTER".into(),
            legacy_text(args, "name", 128)?,
            legacy_enum(args, "class", &CONSISTENCY_CLASSES)?,
        ]),
        "ns_unregister" => finish(vec![
            "FEDERATION".into(),
            "NS.UNREGISTER".into(),
            legacy_text(args, "name", 128)?,
        ]),
        "moveslots" => b_moveslots(seeds, args),
        "bgsave" => b_bgsave(seeds, args),
        _ => Err(ActionError::new("UNKNOWN_ACTION", "not in the allowlist")),
    }
}

#[derive(Clone, Debug)]
enum ParamSpec {
    Int { lo: i64, hi: i64 },
    Enum { values: Vec<String> },
    Hex32,
    Text { max: usize },
    Missing,
}

#[derive(Clone, Debug)]
enum Kind {
    Builtin {
        builder: Builder,
    },
    Extra {
        wire: Vec<String>,
        params: BTreeMap<String, ParamSpec>,
    },
}

#[derive(Clone)]
pub struct Action {
    pub name: String,
    pub title: String,
    /// For the UI form.
    pub arg_schema: Vec<Value>,
    kind: Kind,
}

impl Action {
    fn builtin(name: &str, title: &str, arg_schema: Vec<Value>, builder: Builder) -> Self {
        Self {
            name: name.into(),
            title: title.into(),
            arg_schema,
            kind: Kind::Builtin { builder },
        }
    }

    /// Typed validation → the exact canonical command and its wire form. This
    /// does not confer permission to dispatch; the dispatch token and UV
    /// assertion are verified by the bridge.
    pub fn canonical(
        &self,
        seeds: &[NodeSpec],
        args: &ActionArgs,
    ) -> Result<PreparedAction, ActionError> {
        if let Some(key) = args.keys().find(|key| {
            !self
                .arg_schema
                .iter()
                .any(|field| field["name"] == key.as_str())
        }) {
            return Err(ActionError::new(
                "BAD_ARG",
                format!("unsupported argument {key}"),
            ));
        }
        match &self.kind {
            Kind::Builtin { builder } => builder(seeds, args),
            Kind::Extra { wire, params } => build_extra(wire, params, args, false),
        }
    }
}

fn build_extra(
    wire: &[String],
    params: &BTreeMap<String, ParamSpec>,
    args: &ActionArgs,
    legacy: bool,
) -> Result<PreparedAction, ActionError> {
    let mut out: Vec<String> = Vec::with_capacity(wire.len());
    for token in wire {
        if let Some(key) = token.strip_prefix('$') {
            let spec = params.get(key).ok_or_else(|| {
                ActionError::new(
                    "BAD_ARG",
                    format!("${key} has no param spec in the action file"),
                )
            })?;
            let value = match spec {
                ParamSpec::Int { lo, hi } => int_arg(args, key, *lo, *hi)?.to_string(),
                ParamSpec::Enum { values } if legacy => legacy_enum(args, key, values)?,
                ParamSpec::Enum { values } => enum_arg(args, key, values)?,
                ParamSpec::Hex32 => hex32(args, key)?,
                ParamSpec::Text { max } if legacy => legacy_text(args, key, *max)?,
                ParamSpec::Text { max } => str_arg(args, key, *max)?,
                ParamSpec::Missing => {
                    return Err(ActionError::new(
                        "BAD_ARG",
                        format!("${key} has no param spec in the action file"),
                    ))
                }
            };
            if value.chars().any(char::is_whitespace) {
                return Err(ActionError::new(
                    "BAD_ARG",
                    format!("${key} cannot contain whitespace"),
                ));
            }
            out.push(value);
        } else {
            out.push(token.clone());
        }
    }
    finish(out)
}

/// Python truthiness, for the `entry.get("name") or default` rule.
fn is_falsy(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !*b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// The allowlist: ten built-ins plus (optionally) operator-authored extras
/// loaded from a file on the bridge host.
#[derive(Clone)]
pub struct ActionRegistry {
    actions: Vec<Action>,
    legacy: bool,
}

impl Default for ActionRegistry {
    fn default() -> Self {
        Self::builtins()
    }
}

fn values(list: &[&str]) -> Value {
    let mut sorted = list.to_vec();
    sorted.sort_unstable();
    Value::Array(sorted.iter().map(|v| Value::String((*v).into())).collect())
}

impl ActionRegistry {
    pub fn builtins() -> Self {
        let arg = |name: &str, kind: &str| json!({"name": name, "type": kind});
        Self {
            legacy: false,
            actions: vec![
                Action::builtin(
                    "moveslots",
                    "Move slot range to a seeded node",
                    vec![
                        arg("first", "int"),
                        arg("last", "int"),
                        arg("target", "string"),
                    ],
                    b_moveslots,
                ),
                Action::builtin(
                    "trust_set",
                    "Set node trust state",
                    vec![
                        arg("uuid", "string"),
                        json!({"name": "state", "type": "enum", "values": values(&TRUST_STATES)}),
                        arg("result", "string"),
                    ],
                    b_trust_set,
                ),
                Action::builtin(
                    "lease_release",
                    "Release a federation lease",
                    vec![arg("lease_id", "string")],
                    |_, args| lease_command("LEASE.RELEASE", args),
                ),
                Action::builtin(
                    "lease_renew",
                    "Renew a federation lease",
                    vec![
                        arg("lease_id", "string"),
                        arg("ttl_ms", "int"),
                        arg("expected_generation", "string"),
                    ],
                    |_, args| lease_command("LEASE.RENEW", args),
                ),
                Action::builtin(
                    "fed_state",
                    "Set federation state",
                    vec![
                        json!({"name": "state", "type": "enum", "values": values(&FEDERATION_STATES)}),
                    ],
                    b_fed_state,
                ),
                Action::builtin(
                    "node_approve",
                    "Approve an enrolled node",
                    vec![
                        arg("uuid", "string"),
                        json!({"name": "enrollment_epoch", "type": "string", "required": false}),
                    ],
                    |_, args| uuid_command("NODE.APPROVE", args),
                ),
                Action::builtin(
                    "node_revoke",
                    "Revoke a node's identity",
                    vec![arg("uuid", "string")],
                    |_, args| uuid_command("NODE.REVOKE", args),
                ),
                Action::builtin(
                    "ns_register",
                    "Register a namespace",
                    vec![
                        arg("name", "string"),
                        json!({"name": "class", "type": "enum", "values": values(&CONSISTENCY_CLASSES)}),
                    ],
                    b_ns_register,
                ),
                Action::builtin(
                    "ns_unregister",
                    "Unregister a namespace",
                    vec![arg("name", "string")],
                    b_ns_unregister,
                ),
                Action::builtin("bgsave", "Persist the store (BGSAVE)", Vec::new(), b_bgsave),
            ],
        }
    }

    /// Python `/api/*` action contract, without changing frozen `/api/v1/*`.
    pub fn legacy() -> Self {
        let mut registry = Self::builtins();
        registry.legacy = true;
        if let Some(action) = registry.actions.iter_mut().find(|a| a.name == "trust_set") {
            action.arg_schema[1]["values"] = values(&LEGACY_TRUST_STATES);
        }
        if let Some(action) = registry
            .actions
            .iter_mut()
            .find(|a| a.name == "node_approve")
        {
            action.arg_schema.pop();
        }
        registry
    }

    pub fn get(&self, name: &str) -> Option<&Action> {
        self.actions.iter().find(|action| action.name == name)
    }

    pub fn schema(&self) -> Vec<Value> {
        self.actions
            .iter()
            .map(|action| json!({"name": action.name, "title": action.title, "args": action.arg_schema}))
            .collect()
    }

    fn param_spec(spec: &Value) -> Result<ParamSpec, ActionError> {
        let bad = |message: &str| ActionError::new("BAD_ACTION_FILE", message);
        let kind = match spec.get("type") {
            None => "string",
            Some(Value::String(kind)) => kind.as_str(),
            _ => return Err(bad("param type must be a string")),
        };
        match kind {
            "int" => {
                let (lo, hi) = match spec.get("range") {
                    None => (0, i64::from(i32::MAX)),
                    Some(Value::Array(range)) if range.len() == 2 => {
                        let lo = range[0]
                            .as_i64()
                            .ok_or_else(|| bad("int range must be two integers"))?;
                        let hi = range[1]
                            .as_i64()
                            .ok_or_else(|| bad("int range must be two integers"))?;
                        (lo, hi)
                    }
                    Some(_) => return Err(bad("int range must be two integers")),
                };
                if lo > hi {
                    return Err(bad("int range lower bound exceeds upper bound"));
                }
                Ok(ParamSpec::Int { lo, hi })
            }
            "enum" => {
                let list = spec.get("values");
                // `_enum_arg` compares the uppercased submission; normalize
                // the file's values too, or a lowercase list could never
                // match (the Python loader left them verbatim).
                let values: Vec<String> = match list {
                    None => Vec::new(),
                    Some(Value::Array(items)) => items
                        .iter()
                        .map(|item| {
                            item.as_str()
                                .filter(|value| {
                                    !value.is_empty()
                                        && value.len() <= 32
                                        && !value.chars().any(char::is_control)
                                })
                                .map(str::to_uppercase)
                                .ok_or_else(|| {
                                    bad("enum values must be non-empty safe strings <=32 bytes")
                                })
                        })
                        .collect::<Result<_, _>>()?,
                    Some(_) => return Err(bad("enum values must be strings")),
                };
                Ok(ParamSpec::Enum { values })
            }
            "hex32" => Ok(ParamSpec::Hex32),
            "string" => {
                let max = match spec.get("max") {
                    None => 256,
                    Some(max) => max
                        .as_u64()
                        .filter(|m| (1..=4096).contains(m))
                        .ok_or_else(|| bad("string max must be an integer in 1..=4096"))?,
                };
                Ok(ParamSpec::Text {
                    max: usize::try_from(max).unwrap_or(256),
                })
            }
            _ => Err(bad("unknown param type")),
        }
    }

    /// Merge operator-declared actions from a JSON file. Returns how many were
    /// added. The file itself is validated hard — a malformed entry is a load
    /// error, not a silent skip.
    pub fn load_extra(
        &mut self,
        path: &Path,
        mut log: impl FnMut(String),
    ) -> Result<usize, ActionError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            ActionError::new(
                "BAD_ACTION_FILE",
                format!("{} unusable: {e}", path.display()),
            )
        })?;
        let spec: Value = serde_json::from_str(&text).map_err(|e| {
            ActionError::new(
                "BAD_ACTION_FILE",
                format!("{} unusable: {e}", path.display()),
            )
        })?;
        let Value::Array(entries) = spec else {
            return Err(ActionError::new(
                "BAD_ACTION_FILE",
                "extra-actions file must be a JSON list",
            ));
        };

        let mut added = 0;
        for (i, entry) in entries.iter().enumerate() {
            let where_ = format!("{}[{}]", path.display(), i);
            let needs_command = || {
                ActionError::new(
                    "BAD_ACTION_FILE",
                    format!("{where_}: needs a non-empty 'command' string list"),
                )
            };
            let Value::Object(entry) = entry else {
                return Err(needs_command());
            };
            let Some(Value::Array(command)) = entry.get("command") else {
                return Err(needs_command());
            };
            if command.is_empty() || !command.iter().all(|t| matches!(t, Value::String(_))) {
                return Err(needs_command());
            }
            let mut wire: Vec<String> = command
                .iter()
                .map(|t| t.as_str().expect("string checked").to_owned())
                .collect();
            wire[0] = wire[0].to_uppercase();
            if wire.iter().any(|t| {
                t.is_empty()
                    || t.chars().any(char::is_control)
                    || (!t.starts_with('$') && t.chars().any(char::is_whitespace))
            }) || wire[0].starts_with('$')
            {
                return Err(ActionError::new(
                    "BAD_ACTION_FILE",
                    format!("{where_}: unsafe command token"),
                ));
            }
            // The touch binds a rendered canonical string. An extra action
            // must not reinterpret a built-in's whitespace-bearing argument.
            if (wire[0] == "FEDERATION"
                && wire.get(1).is_some_and(|sub| {
                    sub.starts_with('$')
                        || [
                            "TRUST.SET",
                            "LEASE.RELEASE",
                            "LEASE.RENEW",
                            "STATE",
                            "NODE.APPROVE",
                            "NODE.REVOKE",
                            "NS.REGISTER",
                            "NS.UNREGISTER",
                        ]
                        .iter()
                        .any(|builtin| sub.eq_ignore_ascii_case(builtin))
                }))
                || (wire[0] == "CLUSTER"
                    && wire.get(1).is_some_and(|sub| {
                        sub.starts_with('$') || sub.eq_ignore_ascii_case("MOVESLOTS")
                    }))
                || wire[0] == "BGSAVE"
            {
                return Err(ActionError::new(
                    "BAD_ACTION_FILE",
                    format!("{where_}: command shadows a built-in"),
                ));
            }
            if FORBIDDEN_EXTRA.contains(&wire[0].as_str()) {
                return Err(ActionError::new(
                    "FORBIDDEN_ACTION",
                    format!(
                        "{where_}: {} is deliberately not bridge-dispatchable",
                        wire[0]
                    ),
                ));
            }
            let declared = entry.get("name");
            let default_name = wire.join("_").to_lowercase();
            let name = match declared {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                Some(value) if is_falsy(value) || matches!(value, Value::String(_)) => default_name,
                None => default_name,
                _ => {
                    return Err(ActionError::new(
                        "BAD_ACTION_FILE",
                        format!("{where_}: bad or duplicate name {declared:?}"),
                    ))
                }
            };
            if name.is_empty() || self.get(&name).is_some() {
                return Err(ActionError::new(
                    "BAD_ACTION_FILE",
                    format!("{where_}: bad or duplicate name {name:?}"),
                ));
            }
            let params: BTreeMap<String, Value> = match entry.get("params") {
                None => BTreeMap::new(),
                Some(Value::Object(map)) => {
                    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                }
                Some(_) => {
                    return Err(ActionError::new(
                        "BAD_ACTION_FILE",
                        format!("{where_}: 'params' must be an object"),
                    ))
                }
            };
            let placeholders: Vec<String> = wire
                .iter()
                .filter(|t| t.starts_with('$'))
                .map(|t| t[1..].to_owned())
                .collect();

            let mut specs: BTreeMap<String, ParamSpec> = BTreeMap::new();
            let mut arg_schema: Vec<Value> = Vec::with_capacity(placeholders.len());
            for key in &placeholders {
                let spec_p = params.get(key);
                let spec_type = spec_p
                    .and_then(|s| s.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("string")
                    .to_owned();
                if let Some(spec) = spec_p {
                    let spec = match spec {
                        Value::Object(_) => spec,
                        _ => {
                            return Err(ActionError::new(
                                "BAD_ACTION_FILE",
                                format!("{where_}: param {key:?} spec must be an object"),
                            ))
                        }
                    };
                    let mut parsed = Self::param_spec(spec)?;
                    if self.legacy {
                        if let (ParamSpec::Enum { values }, Some(Value::Array(items))) =
                            (&mut parsed, spec.get("values"))
                        {
                            *values = items
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect();
                        }
                    }
                    specs.insert(key.clone(), parsed);
                } else {
                    specs.insert(key.clone(), ParamSpec::Missing);
                }
                let mut schema = json!({"name": key, "type": spec_type});
                if let Some(Value::Array(list)) = spec_p.and_then(|s| s.get("values")) {
                    let mut sorted: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
                    sorted.sort_unstable();
                    schema["values"] =
                        Value::Array(sorted.iter().map(|v| Value::String((*v).into())).collect());
                }
                arg_schema.push(schema);
            }

            let title = match entry.get("title") {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                _ => name.clone(),
            };
            self.actions.push(Action {
                name: name.clone(),
                title,
                arg_schema,
                kind: Kind::Extra {
                    wire: wire.clone(),
                    params: specs,
                },
            });
            added += 1;
            log(format!(
                "EXTRA-ACTION loaded '{name}' -> {}",
                wire.join(" ")
            ));
        }
        Ok(added)
    }

    pub fn prepare<F: AuthenticatedFleet>(
        &self,
        fleet: &F,
        action_name: &str,
        args: &ActionArgs,
    ) -> Result<PreparedAction, ActionError> {
        self.prepare_with_seeds(fleet.seeds(), action_name, args)
    }

    pub fn prepare_with_seeds(
        &self,
        seeds: &[NodeSpec],
        action_name: &str,
        args: &ActionArgs,
    ) -> Result<PreparedAction, ActionError> {
        let action = self.get(action_name).ok_or_else(|| {
            ActionError::new(
                "UNKNOWN_ACTION",
                format!("{action_name:?} is not in the allowlist"),
            )
        })?;
        if self.legacy && matches!(action.kind, Kind::Builtin { .. }) {
            if let Some(key) = args.keys().find(|key| {
                !action
                    .arg_schema
                    .iter()
                    .any(|field| field["name"] == key.as_str())
            }) {
                return Err(ActionError::new(
                    "BAD_ARG",
                    format!("unsupported argument {key}"),
                ));
            }
            legacy_prepare(seeds, action_name, args)
        } else if self.legacy && matches!(action.kind, Kind::Extra { .. }) {
            if let Some(key) = args.keys().find(|key| {
                !action
                    .arg_schema
                    .iter()
                    .any(|field| field["name"] == key.as_str())
            }) {
                return Err(ActionError::new(
                    "BAD_ARG",
                    format!("unsupported argument {key}"),
                ));
            }
            if let Kind::Extra { wire, params } = &action.kind {
                build_extra(wire, params, args, true)
            } else {
                unreachable!()
            }
        } else {
            action.canonical(seeds, args)
        }
    }

    /// Validate → dispatch once on the first seeded node → relay the server's
    /// answer verbatim. Called ONLY after a verified command-bound WebAuthn
    /// assertion for the exact canonical command. Mutations never retry or
    /// fail over after a transport error: the command may already have landed.
    pub fn dispatch<F: AuthenticatedFleet>(
        &self,
        fleet: &mut F,
        action_name: &str,
        args: &ActionArgs,
        mut log: impl FnMut(String),
    ) -> Result<DispatchResult, ActionError> {
        let prepared = self.prepare(fleet, action_name, args)?;
        let principal = fleet.principal().to_owned();
        let canonical = prepared.canonical.clone();
        let argv: Vec<Vec<u8>> = prepared
            .wire
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        let refs: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
        let idx = 0;
        match fleet.call_mutation(idx, &refs) {
            Ok(reply) => {
                let text = reply_to_json(&reply);
                log(format!(
                    "ACTION principal={principal} node={idx} cmd={canonical:?} -> ok"
                ));
                Ok(DispatchResult {
                    ok: true,
                    reply: Some(text),
                    error: None,
                    command: canonical,
                })
            }
            Err(error) => {
                let err = api_error(&error);
                let outcome = if err.error_class == "NOPERM" || err.error_class == "NOAUTH" {
                    format!("refused {}", err.error_class)
                } else {
                    "no replay after transport failure".into()
                };
                log(format!(
                    "ACTION principal={principal} node={idx} cmd={canonical:?} -> {outcome}"
                ));
                Ok(DispatchResult {
                    ok: false,
                    reply: None,
                    error: Some(err),
                    command: canonical,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DispatchResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    pub command: String,
}

/// Prepare only (built-in allowlist): validates and renders the exact command
/// that a verified ceremony must bind. Never dispatches.
pub fn prepare_action(
    seeds: &[NodeSpec],
    name: &str,
    args: &ActionArgs,
) -> Result<PreparedAction, BrowserError> {
    ActionRegistry::builtins()
        .prepare_with_seeds(seeds, name, args)
        .map_err(|error| match error.code {
            "UNKNOWN_ACTION" => BrowserError::UnknownAction,
            _ => BrowserError::BadArg(error.message),
        })
}

#[cfg(test)]
mod d9_wire_tests {
    use super::*;
    const ID: &str = "01234567-89ab-cdef-0123-456789abcdef";

    fn prepare(name: &str, fields: &[(&str, Arg)]) -> Result<PreparedAction, ActionError> {
        let args = fields
            .iter()
            .map(|(key, value)| ((*key).into(), value.clone()))
            .collect();
        ActionRegistry::builtins().prepare_with_seeds(&[], name, &args)
    }

    #[test]
    fn legacy_python_wire_contract_keeps_frozen_v1_separate() {
        let registry = ActionRegistry::legacy();
        let legacy = |name: &str, fields: &[(&str, Arg)]| {
            registry.prepare_with_seeds(
                &[],
                name,
                &fields
                    .iter()
                    .map(|(k, v)| ((*k).into(), v.clone()))
                    .collect(),
            )
        };
        let id = "0123456789abcdef0123456789ABCDEF";
        assert_eq!(
            legacy("node_approve", &[("uuid", Arg::Text(id.into()))])
                .unwrap()
                .canonical,
            "FEDERATION NODE.APPROVE 0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            legacy("node_approve", &[("uuid", Arg::Text(ID.into()))])
                .unwrap_err()
                .code,
            "BAD_ARG"
        );
        assert_eq!(
            legacy(
                "node_approve",
                &[
                    ("uuid", Arg::Text(id.into())),
                    ("enrollment_epoch", Arg::Text("42".into()))
                ]
            )
            .unwrap_err()
            .code,
            "BAD_ARG"
        );
        assert_eq!(
            legacy(
                "trust_set",
                &[
                    ("uuid", Arg::Text(id.into())),
                    ("state", Arg::Text("approved".into())),
                    ("result", Arg::Text("x".repeat(64)))
                ]
            )
            .unwrap()
            .wire[3],
            "APPROVED"
        );
        assert_eq!(
            legacy(
                "trust_set",
                &[
                    ("uuid", Arg::Text(id.into())),
                    ("state", Arg::Text("TRUSTED".into())),
                    ("result", Arg::Text("x".into()))
                ]
            )
            .unwrap_err()
            .code,
            "BAD_ARG"
        );
        assert_eq!(
            legacy("fed_state", &[("state", Arg::Text("fenced".into()))])
                .unwrap()
                .canonical,
            "FEDERATION STATE FENCED"
        );
        assert_eq!(
            ActionRegistry::builtins()
                .prepare_with_seeds(
                    &[],
                    "fed_state",
                    &[("state".into(), Arg::Text("fenced".into()))].into()
                )
                .unwrap()
                .canonical,
            "FEDERATION STATE fenced"
        );
        assert!(legacy(
            "ns_register",
            &[
                ("name", Arg::Text("é".repeat(128))),
                ("class", Arg::Text("eventual".into()))
            ]
        )
        .is_ok());
        assert_eq!(
            legacy("ns_unregister", &[("name", Arg::Text("x".repeat(129)))])
                .unwrap_err()
                .code,
            "BAD_ARG"
        );
        assert_eq!(
            legacy(
                "lease_renew",
                &[
                    ("lease_id", Arg::Text("lease".into())),
                    ("ttl_ms", Arg::Int(1)),
                    ("expected_generation", Arg::Text(u64::MAX.to_string()))
                ]
            )
            .unwrap_err()
            .code,
            "BAD_ARG"
        );
    }

    #[test]
    fn extra_specs_fail_closed_before_any_dispatch() {
        for invalid in [
            json!({"type":"raw"}),
            json!({"type":42}),
            json!({"type":"int", "range":[9,2]}),
            json!({"type":"enum", "values":["GOOD", 2]}),
            json!({"type":"string", "max":0}),
        ] {
            assert_eq!(
                ActionRegistry::param_spec(&invalid).unwrap_err().code,
                "BAD_ACTION_FILE"
            );
        }
        let spec =
            ActionRegistry::param_spec(&json!({"type":"enum", "values":["lowercase"]})).unwrap();
        assert!(matches!(spec, ParamSpec::Enum { values } if values == ["LOWERCASE"]));
        let wire = vec!["REPL".into(), "$mode".into()];
        let args = [("mode".into(), Arg::Text("sync".into()))]
            .into_iter()
            .collect();
        let mut params = BTreeMap::new();
        params.insert(
            "mode".into(),
            ParamSpec::Enum {
                values: vec!["SYNC".into()],
            },
        );
        assert_eq!(
            build_extra(&wire, &params, &args, true).unwrap().canonical,
            "REPL SYNC"
        );
        params.insert(
            "mode".into(),
            ParamSpec::Enum {
                values: vec!["sync".into()],
            },
        );
        assert_eq!(
            build_extra(&wire, &params, &args, true).unwrap_err().code,
            "BAD_ARG"
        );
        params.insert("mode".into(), ParamSpec::Text { max: 256 });
        let spaced = [("mode".into(), Arg::Text("a b".into()))]
            .into_iter()
            .collect();
        assert_eq!(
            build_extra(&wire, &params, &spaced, true).unwrap_err().code,
            "BAD_ARG"
        );
    }

    #[test]
    fn c_wire_contract_and_boundaries() {
        let trust = [
            ("uuid", Arg::Text(ID.into())),
            ("state", Arg::Text("TRUSTED_DEGRADED".into())),
            ("result", Arg::Text("Attested: pass".into())),
        ];
        assert_eq!(
            prepare("trust_set", &trust).unwrap().wire,
            [
                "FEDERATION",
                "TRUST.SET",
                ID,
                "TRUSTED_DEGRADED",
                "Attested: pass"
            ]
        );
        assert_eq!(
            prepare("fed_state", &[("state", Arg::Text("fenced".into()))])
                .unwrap()
                .wire,
            ["FEDERATION", "STATE", "fenced"]
        );
        for invalid in [
            "0123456789abcdef0123456789abcdef",
            "01234567-89AB-cdef-0123-456789abcdef",
        ] {
            assert_eq!(
                prepare("node_revoke", &[("uuid", Arg::Text(invalid.into()))])
                    .unwrap_err()
                    .code,
                "BAD_ARG"
            );
        }
        let renew = [
            ("lease_id", Arg::Text(ID.into())),
            ("ttl_ms", Arg::Int(86_400_000)),
            ("expected_generation", Arg::Text((u64::MAX - 1).to_string())),
        ];
        assert_eq!(
            prepare("lease_renew", &renew).unwrap().wire,
            [
                "FEDERATION",
                "LEASE.RENEW",
                ID,
                "86400000",
                "18446744073709551614"
            ]
        );
        assert_eq!(
            prepare("lease_renew", &renew[..2]).unwrap_err().code,
            "BAD_ARG"
        );
        for ttl in [0, 86_400_001] {
            let mut invalid = renew.clone();
            invalid[1].1 = Arg::Int(ttl);
            assert_eq!(
                prepare("lease_renew", &invalid).unwrap_err().code,
                "BAD_ARG"
            );
        }
        assert_eq!(
            prepare(
                "trust_set",
                &[
                    ("uuid", Arg::Text(ID.into())),
                    ("state", Arg::Text("APPROVED".into())),
                    ("result", Arg::Text("pass".into()))
                ]
            )
            .unwrap_err()
            .code,
            "BAD_ARG"
        );
        for generation in ["0", "18446744073709551615", "-1", "1e2"] {
            let mut invalid = renew.clone();
            invalid[2].1 = Arg::Text(generation.into());
            assert_eq!(
                prepare("lease_renew", &invalid).unwrap_err().code,
                "BAD_ARG"
            );
        }
        assert_eq!(
            prepare(
                "node_approve",
                &[
                    ("uuid", Arg::Text(ID.into())),
                    ("enrollment_epoch", Arg::Text(i64::MAX.to_string()))
                ]
            )
            .unwrap()
            .wire,
            ["FEDERATION", "NODE.APPROVE", ID, "9223372036854775807"]
        );
        for epoch in ["0", "9223372036854775808", "1.0", "-1"] {
            assert_eq!(
                prepare(
                    "node_approve",
                    &[
                        ("uuid", Arg::Text(ID.into())),
                        ("enrollment_epoch", Arg::Text(epoch.into()))
                    ]
                )
                .unwrap_err()
                .code,
                "BAD_ARG"
            );
        }
        assert!(prepare(
            "ns_register",
            &[
                ("name", Arg::Text("é".repeat(31))),
                ("class", Arg::Text("LOCAL".into()))
            ]
        )
        .is_ok());
        for name in ["é".repeat(32), "a\u{0085}b".into(), "a\0b".into()] {
            assert_eq!(
                prepare(
                    "ns_register",
                    &[
                        ("name", Arg::Text(name)),
                        ("class", Arg::Text("LOCAL".into()))
                    ]
                )
                .unwrap_err()
                .code,
                "BAD_ARG"
            );
        }
        assert_eq!(
            prepare("bgsave", &[("ignored", Arg::Bool(true))])
                .unwrap_err()
                .code,
            "BAD_ARG"
        );
        assert_eq!(prepare("missing", &[]).unwrap_err().code, "UNKNOWN_ACTION");
    }
}
