#![cfg(feature = "python-port")]
//! Browser slice tests: scripted authenticated RESP replies, no sockets or
//! network side effects (the fleet's real connect/AUTH path is exercised
//! against a loopback mock at the end). The C/Python negative test and the
//! Rust `qihse_browser_negative` runner own the real engine's clearance/SCI
//! enforcement; these tests pin adapter propagation and the read model.
use std::collections::VecDeque;

use qihse_rs::controller::Reply;
use qihse_rs::python_browser::actions::{
    prepare_action, ActionArgs, ActionError, ActionRegistry, Arg,
};
use qihse_rs::python_browser::fleet::{
    self, moved_retarget, parse_cluster_node_line, parse_kv_blob, spec_for_addr, ApiError,
    AuthenticatedFleet, NodeSpec, SessionFleet,
};
use qihse_rs::python_browser::keyspace::{browse, census, fetch, key_meta};
use qihse_rs::python_browser::{crc16, keyslot, BrowserError, MAX_KEYS_PER_NODE, SLOT_COUNT};

#[path = "browser_support/mock_resp.rs"]
mod mock_resp;

struct Step {
    node: usize,
    args: Vec<Vec<u8>>,
    reply: Result<Reply, BrowserError>,
}
struct Script {
    seeds: Vec<NodeSpec>,
    steps: VecDeque<Step>,
}

impl Script {
    fn new(seeds: &[&str], steps: Vec<Step>) -> Self {
        Self {
            seeds: seeds.iter().map(|s| NodeSpec::parse(s).unwrap()).collect(),
            steps: steps.into(),
        }
    }
    fn finished(&self) {
        assert!(
            self.steps.is_empty(),
            "missing commands: {:?}",
            self.steps
                .iter()
                .map(|s| String::from_utf8_lossy(&s.args[0]))
                .collect::<Vec<_>>()
        );
    }
}
impl AuthenticatedFleet for Script {
    fn seeds(&self) -> &[NodeSpec] {
        &self.seeds
    }
    fn principal(&self) -> &str {
        "low"
    }
    fn call(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        let step = self.steps.pop_front().expect("unexpected network command");
        assert_eq!(node, step.node);
        assert_eq!(
            args,
            step.args.iter().map(Vec::as_slice).collect::<Vec<_>>()
        );
        step.reply
    }
    fn call_mutation(&mut self, node: usize, args: &[&[u8]]) -> Result<Reply, BrowserError> {
        self.call(node, args)
    }
}
fn step(node: usize, args: &[&[u8]], reply: Result<Reply, BrowserError>) -> Step {
    Step {
        node,
        args: args.iter().map(|v| v.to_vec()).collect(),
        reply,
    }
}
fn denied(class: &str) -> BrowserError {
    BrowserError::Server {
        class: class.into(),
        message: "classified or wrong tenant".into(),
    }
}
fn moved(to: &str) -> BrowserError {
    BrowserError::Server {
        class: "MOVED".into(),
        message: format!("1234 {to}"),
    }
}
fn slots(host: &str, port: i64) -> Reply {
    Reply::Array(vec![Reply::Array(vec![
        Reply::Int(0),
        Reply::Int(16383),
        Reply::Array(vec![
            Reply::Bulk(host.as_bytes().to_vec()),
            Reply::Int(port),
            Reply::Bulk(b"nodeid0".to_vec()),
        ]),
    ])])
}
fn bulk(text: &str) -> Result<Reply, BrowserError> {
    Ok(Reply::Bulk(text.as_bytes().to_vec()))
}
fn scan(cursor: &str, keys: &[&str]) -> Reply {
    Reply::Array(vec![
        Reply::Bulk(cursor.as_bytes().to_vec()),
        Reply::Array(
            keys.iter()
                .map(|key| Reply::Bulk(key.as_bytes().to_vec()))
                .collect(),
        ),
    ])
}
fn args(pairs: &[(&str, Arg)]) -> ActionArgs {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

// ── slots ──────────────────────────────────────────────────────────────────

#[test]
fn slot_vectors_and_hash_tags_match_python() {
    assert_eq!(crc16(b"123456789"), 0x31c3);
    assert_eq!(keyslot(b"foo"), 12182);
    assert_eq!(keyslot(b"bar"), 5061);
    assert_eq!(keyslot(b"hello"), 866);
    assert_eq!(keyslot(b"{user}.following"), keyslot(b"user"));
    assert_eq!(keyslot(b"{}foo"), crc16(b"{}foo") % 16384);
    assert_eq!(SLOT_COUNT, 16_384);
}

// ── browse ─────────────────────────────────────────────────────────────────

#[test]
fn classified_and_sci_filtered_keys_never_materialize() {
    // The real server's authenticated SCAN reply excludes high-classification
    // and unheld-SCI records. No client-side fallback or raw read is used.
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![step(
            0,
            &[b"SCAN", b"0", b"MATCH", b"*", b"COUNT", b"50"],
            Ok(scan("0", &["pub:welcome"])),
        )],
    );
    let listing = browse(&mut fleet, "*", None, 50).unwrap();
    assert_eq!(listing.keys.len(), 1);
    assert_eq!(listing.keys[0].key, "pub:welcome");
    assert!(!format!("{listing:?}").contains("sec:codeword-roster"));
    fleet.finished();
}

#[test]
fn low_clearance_and_tenant_denials_are_not_successful_empty_listings() {
    for class in ["NOPERM", "NOAUTH"] {
        let mut fleet = Script::new(
            &["n0:7100", "n1:7101"],
            vec![step(
                0,
                &[b"SCAN", b"0", b"MATCH", b"*", b"COUNT", b"50"],
                Err(denied(class)),
            )],
        );
        assert!(
            matches!(browse(&mut fleet, "*", None, 50), Err(BrowserError::Server { class: c, .. }) if c == class)
        );
        fleet.finished(); // no second-node failover on authoritative refusal
    }
}

#[test]
fn listing_bounds_and_failed_nodes_are_explicit() {
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            step(
                0,
                &[b"SCAN", b"0", b"MATCH", b"pub:*", b"COUNT", b"1"],
                Err(BrowserError::BadArg("transport unavailable".into())),
            ),
            step(
                1,
                &[b"SCAN", b"0", b"MATCH", b"pub:*", b"COUNT", b"1"],
                Ok(scan("123", &["pub:a"])),
            ),
        ],
    );
    let listing = browse(&mut fleet, "pub:*", None, 1).unwrap();
    assert_eq!(listing.keys.len(), 1);
    assert!(listing.truncated);
    assert_eq!(listing.node_errors.len(), 1);
    let rendered = listing.to_json();
    assert_eq!(
        rendered["node_errors"][0]["error"]["error_class"],
        "BRIDGE_CLIENT"
    );
    assert!(rendered["keys"].is_array());
    fleet.finished();
    assert!(matches!(
        browse(&mut fleet, &"*".repeat(257), None, 1),
        Err(BrowserError::BadArg(_))
    ));
    assert!(matches!(
        browse(&mut fleet, "*", Some(99), 1),
        Err(BrowserError::BadArg(_))
    ));
    assert!(matches!(
        browse(&mut fleet, "*", None, MAX_KEYS_PER_NODE + 1),
        Err(BrowserError::BadArg(_))
    ));
}

#[test]
fn server_page_continues_until_cursor_zero() {
    let keys: Vec<String> = (0..4096).map(|i| format!("pub:{i:04}")).collect();
    let first = Reply::Array(vec![
        Reply::Bulk(b"123".to_vec()),
        Reply::Array(
            keys.iter()
                .map(|key| Reply::Bulk(key.as_bytes().to_vec()))
                .collect(),
        ),
    ]);
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(
                0,
                &[b"SCAN", b"0", b"MATCH", b"pub:*", b"COUNT", b"4096"],
                Ok(first),
            ),
            step(
                0,
                &[b"SCAN", b"123", b"MATCH", b"pub:*", b"COUNT", b"4096"],
                Ok(scan("0", &["pub:4096"])),
            ),
        ],
    );
    let listing = browse(&mut fleet, "pub:*", None, MAX_KEYS_PER_NODE).unwrap();
    assert_eq!(listing.keys.len(), 4097);
    assert!(!listing.truncated);
    fleet.finished();
}

#[test]
fn scan_final_page_over_limit_is_incomplete() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(
                0,
                &[b"SCAN", b"0", b"MATCH", b"*", b"COUNT", b"3"],
                Ok(scan("123", &["pub:a", "pub:b"])),
            ),
            step(
                0,
                &[b"SCAN", b"123", b"MATCH", b"*", b"COUNT", b"3"],
                Ok(scan("0", &["pub:c", "pub:d"])),
            ),
        ],
    );
    let listing = browse(&mut fleet, "*", None, 3).unwrap();
    assert_eq!(listing.keys.len(), 3);
    assert!(listing.truncated);
    fleet.finished();
}

#[test]
fn scan_continuation_requires_existing_authenticated_socket() {
    let mut fleet = SessionFleet::new(
        vec![NodeSpec::parse("127.0.0.1:7100").unwrap()],
        "low".into(),
        "secret".into(),
    )
    .unwrap();
    assert!(matches!(
        fleet.scan_continuation(0, &[b"SCAN", b"123"]),
        Err(BrowserError::Controller(_))
    ));
}

#[test]
fn scan_dropped_connection_does_not_reauthenticate_for_cursor() {
    let node = mock_resp::MockNode::start(|args, _| match mock_resp::text(args, 0).as_str() {
        "AUTH" => Some(mock_resp::simple("OK")),
        "SCAN" if mock_resp::text(args, 1) == "0" => Some(mock_resp::array(&[
            mock_resp::bulk("123"),
            mock_resp::array(&[mock_resp::bulk("pub:a")]),
        ])),
        "SCAN" => None,
        _ => panic!("unexpected command"),
    });
    let mut fleet = SessionFleet::new(
        vec![NodeSpec::parse(&node.addr()).unwrap()],
        "low".into(),
        "secret".into(),
    )
    .unwrap();
    let listing = browse(&mut fleet, "*", None, 3).unwrap();
    assert!(listing.truncated);
    assert_eq!(listing.keys[0].key, "pub:a");
    assert_eq!(listing.node_errors.len(), 1);
    let commands = node.commands();
    assert_eq!(commands.iter().filter(|args| args[0] == "AUTH").count(), 1);
    assert_eq!(commands.iter().filter(|args| args[0] == "SCAN").count(), 2);
}

#[test]
fn scan_invalidated_after_partial_page_is_reported_not_completed() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(
                0,
                &[b"SCAN", b"0", b"MATCH", b"*", b"COUNT", b"3"],
                Ok(scan("123", &["pub:a"])),
            ),
            step(
                0,
                &[b"SCAN", b"123", b"MATCH", b"*", b"COUNT", b"3"],
                Err(BrowserError::Server {
                    class: "ERR".into(),
                    message: "SCAN invalidated or work limit exceeded; restart at 0".into(),
                }),
            ),
        ],
    );
    let listing = browse(&mut fleet, "*", None, 3).unwrap();
    assert_eq!(listing.keys.len(), 1);
    assert!(listing.truncated);
    assert!(listing.node_errors[0].1.to_string().contains("invalidated"));
    fleet.finished();
}

// ── fetch / key_meta ───────────────────────────────────────────────────────

#[test]
fn direct_id_denial_never_fetches_value_or_metadata() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(0, &[b"TYPE", b"sec:natsec-brief"], Err(denied("NOPERM"))),
        ],
    );
    let detail = fetch(&mut fleet, "sec:natsec-brief");
    assert_eq!(
        detail.error.as_ref().map(|e| e.error_class.as_str()),
        Some("NOPERM")
    );
    assert!(detail.preview.is_none() && detail.node.is_none() && detail.truncated.is_none());
    fleet.finished(); // no GETRANGE after refusal
}

#[test]
fn invisible_record_is_indistinguishable_from_missing_and_no_value_read() {
    // The engine can deliberately return TYPE none instead of NOPERM for an
    // under-cleared key; preserve that server contract without probing further.
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(
                0,
                &[b"TYPE", b"sec:natsec-brief"],
                Ok(Reply::Simple("none".into())),
            ),
        ],
    );
    let detail = fetch(&mut fleet, "sec:natsec-brief");
    assert!(!detail.exists);
    assert_eq!(detail.r#type.as_deref(), Some("none"));
    assert!(detail.preview.is_none());
    assert_eq!(detail.node, Some(0));
    fleet.finished();
}

#[test]
fn denied_preview_does_not_return_partial_metadata_as_success() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(
                0,
                &[b"TYPE", b"sec:codeword-roster"],
                Ok(Reply::Simple("string".into())),
            ),
            step(
                0,
                &[b"GETRANGE", b"sec:codeword-roster", b"0", b"4095"],
                Err(denied("NOPERM")),
            ),
        ],
    );
    let detail = fetch(&mut fleet, "sec:codeword-roster");
    assert_eq!(
        detail.error.as_ref().map(|e| e.error_class.as_str()),
        Some("NOPERM")
    );
    assert!(detail.preview.is_none() && detail.hex.is_none());
    fleet.finished();
}

#[test]
fn seeded_owner_only_bounded_preview_and_hex_head() {
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("N1", 7101))),
            step(
                1,
                &[b"TYPE", b"pub:welcome"],
                Ok(Reply::Simple("string".into())),
            ),
            step(
                1,
                &[b"GETRANGE", b"pub:welcome", b"0", b"4095"],
                bulk("hello"),
            ),
            step(
                1,
                &[b"GETRANGE", b"pub:welcome", b"0", b"255"],
                bulk("hello"),
            ),
        ],
    );
    let detail = serde_json::to_value(fetch(&mut fleet, "pub:welcome")).unwrap();
    assert_eq!(detail["node"], 1);
    assert_eq!(detail["preview"], "hello");
    assert_eq!(detail["preview_kind"], "text");
    assert_eq!(detail["truncated"], false);
    assert_eq!(detail["hex"], "68656c6c6f");
    assert_eq!(detail["hex_len"], 5);
    assert!(detail.get("error").is_none());
    fleet.finished();

    // A 4096-byte string flags truncation and the hex head stops at 256 bytes.
    let long = "x".repeat(4096);
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(
                0,
                &[b"TYPE", b"pub:long"],
                Ok(Reply::Simple("string".into())),
            ),
            step(0, &[b"GETRANGE", b"pub:long", b"0", b"4095"], bulk(&long)),
            step(
                0,
                &[b"GETRANGE", b"pub:long", b"0", b"255"],
                bulk(&"x".repeat(256)),
            ),
        ],
    );
    let detail = fetch(&mut fleet, "pub:long");
    assert_eq!(detail.truncated, Some(true));
    assert_eq!(detail.hex_len, Some(256));
    fleet.finished();
}

#[test]
fn unseeded_slot_owner_is_never_dialed_and_moved_to_unseeded_is_an_error() {
    // Owner unknown among seeds → first healthy seed → the server answers
    // MOVED to an address that is not a seed: that is an error, not a dial.
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(
                0,
                &[b"CLUSTER", b"SLOTS"],
                Ok(slots("attacker.example", 7390)),
            ),
            step(0, &[b"PING"], Ok(Reply::Simple("PONG".into()))),
            step(
                0,
                &[b"TYPE", b"pub:welcome"],
                Err(moved("attacker.example:7390")),
            ),
        ],
    );
    let detail = fetch(&mut fleet, "pub:welcome");
    let error = detail.error.expect("unseeded MOVED is an error");
    assert_eq!(
        (error.error_class.as_str(), error.message.as_str()),
        ("MOVED", "owner is not a seeded node")
    );
    assert!(detail.preview.is_none());
    fleet.finished(); // never connect to an address advertised by the server
}

#[test]
fn moved_retargets_once_to_a_seeded_node() {
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("10.0.0.9", 7390))),
            step(0, &[b"PING"], Ok(Reply::Simple("PONG".into()))),
            step(1, &[b"PING"], Ok(Reply::Simple("PONG".into()))),
            step(0, &[b"TYPE", b"pub:moved"], Err(moved("n1:7101"))),
            step(
                1,
                &[b"TYPE", b"pub:moved"],
                Ok(Reply::Simple("list".into())),
            ),
            step(
                1,
                &[b"LRANGE", b"pub:moved", b"0", b"49"],
                Ok(Reply::Array(vec![bulk("a").unwrap(), bulk("b").unwrap()])),
            ),
        ],
    );
    let detail = fetch(&mut fleet, "pub:moved");
    assert!(detail.error.is_none());
    assert_eq!(detail.node, Some(1));
    assert_eq!(detail.preview_kind.as_deref(), Some("list"));
    assert_eq!(detail.preview, Some(serde_json::json!(["a", "b"])));
    assert_eq!(detail.truncated, Some(false));
    fleet.finished();
}

#[test]
fn type_aware_previews_for_hash_set_and_zset_are_bounded() {
    let members: Vec<Reply> = (0..60)
        .map(|i| Reply::Bulk(format!("m{i}").into_bytes()))
        .collect();
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(0, &[b"TYPE", b"h"], Ok(Reply::Simple("hash".into()))),
            step(
                0,
                &[b"HGETALL", b"h"],
                Ok(Reply::Array(vec![
                    bulk("k").unwrap(),
                    bulk("v").unwrap(),
                    bulk("k2").unwrap(),
                    bulk("v2").unwrap(),
                ])),
            ),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(0, &[b"TYPE", b"s"], Ok(Reply::Simple("set".into()))),
            step(0, &[b"SMEMBERS", b"s"], Ok(Reply::Array(members.clone()))),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(0, &[b"TYPE", b"z"], Ok(Reply::Simple("zset".into()))),
            step(
                0,
                &[b"ZRANGE", b"z", b"0", b"49", b"WITHSCORES"],
                Ok(Reply::Array(vec![bulk("a").unwrap(), bulk("1.5").unwrap()])),
            ),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(
                0,
                &[b"TYPE", b"unknown"],
                Ok(Reply::Simple("stream".into())),
            ),
        ],
    );
    let hash = fetch(&mut fleet, "h");
    assert_eq!(
        hash.preview,
        Some(serde_json::json!([["k", "v"], ["k2", "v2"]]))
    );
    assert_eq!(hash.preview_kind.as_deref(), Some("hash"));
    let set = fetch(&mut fleet, "s");
    assert_eq!(
        set.preview
            .as_ref()
            .and_then(|p| p.as_array())
            .map(Vec::len),
        Some(50)
    );
    assert_eq!(set.truncated, Some(true));
    let zset = fetch(&mut fleet, "z");
    assert_eq!(zset.preview, Some(serde_json::json!([["a", "1.5"]])));
    let unknown = fetch(&mut fleet, "unknown");
    assert_eq!(unknown.r#type.as_deref(), Some("stream"));
    assert!(unknown.preview.is_none() && unknown.preview_kind.is_none());
    fleet.finished();
}

#[test]
fn malformed_or_oversized_preview_never_looks_like_a_successful_truncation() {
    let cases = [
        (
            "h",
            "hash",
            b"HGETALL".as_slice(),
            Reply::Array(vec![bulk("orphan").unwrap()]),
        ),
        (
            "s",
            "set",
            b"SMEMBERS".as_slice(),
            Reply::Array(vec![Reply::Bulk(vec![b'x'; 1024 * 1024 + 1])]),
        ),
        (
            "s",
            "set",
            b"SMEMBERS".as_slice(),
            Reply::Array(vec![bulk("x").unwrap(); 1025]),
        ),
    ];
    for (key, kind, cmd, reply) in cases {
        let mut fleet = Script::new(
            &["n0:7100"],
            vec![
                step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
                step(
                    0,
                    &[b"TYPE", key.as_bytes()],
                    Ok(Reply::Simple(kind.into())),
                ),
                step(0, &[cmd, key.as_bytes()], Ok(reply)),
            ],
        );
        let detail = fetch(&mut fleet, key);
        assert!(detail.error.is_some());
        assert!(detail.preview.is_none() && detail.truncated.is_none());
        fleet.finished();
    }
}

#[test]
fn malformed_type_cannot_be_rendered_as_key_existence() {
    for reply in [Reply::Array(vec![]), Reply::Bulk(vec![0xff])] {
        let mut fleet = Script::new(
            &["n0:7100"],
            vec![
                step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
                step(0, &[b"TYPE", b"sec:x"], Ok(reply.clone())),
            ],
        );
        let detail = fetch(&mut fleet, "sec:x");
        assert!(!detail.exists && detail.r#type.is_none());
        assert_eq!(
            detail.error.as_ref().map(|e| e.error_class.as_str()),
            Some("BRIDGE_CLIENT")
        );
        fleet.finished();

        let mut fleet = Script::new(
            &["n0:7100"],
            vec![
                step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
                step(0, &[b"TYPE", b"sec:x"], Ok(reply)),
            ],
        );
        let meta = key_meta(&mut fleet, "sec:x");
        assert!(!meta.exists && meta.r#type.is_none());
        assert_eq!(
            meta.error.as_ref().map(|e| e.error_class.as_str()),
            Some("BRIDGE_CLIENT")
        );
        fleet.finished();
    }
}

#[test]
fn key_meta_reports_type_ttl_and_size_or_the_typed_error() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(
                0,
                &[b"TYPE", b"pub:welcome"],
                Ok(Reply::Simple("string".into())),
            ),
            step(0, &[b"TTL", b"pub:welcome"], Ok(Reply::Int(-1))),
            step(0, &[b"STRLEN", b"pub:welcome"], Ok(Reply::Int(13))),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(0, &[b"TYPE", b"sec:x"], Err(denied("NOPERM"))),
        ],
    );
    let meta = key_meta(&mut fleet, "pub:welcome");
    assert!(meta.exists && meta.error.is_none());
    assert_eq!(
        (meta.r#type.as_deref(), meta.ttl, meta.size),
        (Some("string"), Some(-1), Some(13))
    );
    let denied_meta = key_meta(&mut fleet, "sec:x");
    assert_eq!(
        denied_meta.error.map(|e| e.error_class),
        Some("NOPERM".into())
    );
    assert!(!denied_meta.exists);
    fleet.finished();
}

#[test]
fn malformed_metadata_cannot_report_key_existence() {
    for tail in [
        vec![step(0, &[b"TTL", b"sec:x"], Ok(Reply::Array(vec![])))],
        vec![
            step(0, &[b"TTL", b"sec:x"], Ok(Reply::Int(-1))),
            step(0, &[b"STRLEN", b"sec:x"], Ok(Reply::Bulk(b"4".to_vec()))),
        ],
    ] {
        let mut steps = vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(0, &[b"TYPE", b"sec:x"], Ok(Reply::Simple("string".into()))),
        ];
        steps.extend(tail);
        let mut fleet = Script::new(&["n0:7100"], steps);
        let meta = key_meta(&mut fleet, "sec:x");
        assert!(!meta.exists && meta.r#type.is_none() && meta.ttl.is_none() && meta.size.is_none());
        assert_eq!(
            meta.error.as_ref().map(|e| e.error_class.as_str()),
            Some("BRIDGE_CLIENT")
        );
        fleet.finished();
    }
}

#[test]
fn metadata_late_denial_does_not_disclose_type_or_size() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
            step(
                0,
                &[b"TYPE", b"sec:sci"],
                Ok(Reply::Simple("string".into())),
            ),
            step(0, &[b"TTL", b"sec:sci"], Err(denied("NOPERM"))),
        ],
    );
    let meta = serde_json::to_value(key_meta(&mut fleet, "sec:sci")).unwrap();
    assert_eq!(meta["error"]["error_class"], "NOPERM");
    assert_eq!(meta["exists"], false);
    assert!(meta["type"].is_null() && meta["ttl"].is_null() && meta["size"].is_null());
    fleet.finished();
}

// ── census ─────────────────────────────────────────────────────────────────

#[test]
fn census_groups_by_first_path_segment_with_per_node_distribution() {
    let keys = [
        "fednode:b",
        "fednode:a",
        "pub:x",
        "fedlease:1",
        "bare",
        "fednode:c",
    ];
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            step(
                0,
                &[b"SCAN", b"0", b"MATCH", b"*", b"COUNT", b"4096"],
                Ok(scan("0", &keys[..3])),
            ),
            step(
                1,
                &[b"SCAN", b"0", b"MATCH", b"*", b"COUNT", b"4096"],
                Ok(scan("0", &keys[3..])),
            ),
        ],
    );
    let census = census(&mut fleet, MAX_KEYS_PER_NODE).unwrap();
    let rendered = serde_json::to_value(&census).unwrap();
    let families = rendered["families"].as_array().unwrap();
    assert_eq!(families[0]["prefix"], "fednode");
    assert_eq!(families[0]["count"], 3);
    assert_eq!(families[0]["nodes"], serde_json::json!({"0": 2, "1": 1}));
    assert_eq!(families[0]["sample"], "fednode:a");
    let prefixes: Vec<&str> = families
        .iter()
        .map(|f| f["prefix"].as_str().unwrap())
        .collect();
    assert_eq!(prefixes, ["fednode", "(bare)", "fedlease", "pub"]); // stable on ties
    assert_eq!(rendered["total"], 6);
    fleet.finished();
}

// ── fleet read model ───────────────────────────────────────────────────────

#[test]
fn topology_relays_failures_and_parses_the_wire_layout() {
    let nodes_text = "id0 127.0.0.1:7100 myself,master - 0 1765000000000 1 connected 0-100 200\n\
                      id1 127.0.0.1:7101 slave,fail id0 1765000000001 1765000000002 2 disconnected 101-199";
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            step(
                0,
                &[b"CLUSTER", b"NODES"],
                Err(BrowserError::Controller(
                    qihse_rs::controller::ControllerError::Closed,
                )),
            ),
            step(1, &[b"CLUSTER", b"NODES"], bulk(nodes_text)),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
        ],
    );
    let topology = fleet::topology(&mut fleet);
    assert_eq!(topology.nodes_text.len(), 2);
    let first = &topology.nodes_text[0];
    assert!(
        first.myself && first.master.is_none() && first.link_state.as_deref() == Some("connected")
    );
    assert_eq!(first.slots, ["0-100", "200"]);
    assert_eq!(topology.nodes_text[1].master.as_deref(), Some("id0"));
    assert_eq!(topology.slots[0].owner_addr, "n0:7100");
    assert_eq!(topology.slots[0].count, 16384);
    assert!(
        topology.error.is_none(),
        "the node that answered wins: {:?}",
        topology.error
    );
    fleet.finished();

    // Every node failing on NODES keeps that error even when SLOTS succeeds.
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(
                0,
                &[b"CLUSTER", b"NODES"],
                Err(BrowserError::Controller(
                    qihse_rs::controller::ControllerError::Closed,
                )),
            ),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
        ],
    );
    let topology = fleet::topology(&mut fleet);
    assert_eq!(
        topology.error.map(|e| e.error_class),
        Some("UNREACHABLE".into())
    );
    assert_eq!(topology.slots.len(), 1);
    fleet.finished();
}

#[test]
fn snapshot_renders_per_node_state_and_slot_counts() {
    let info = "# Server\r\nredis_version:7.0.0\r\nconnected_clients:3\r\nqihse_version:1.2.3\r\nactive_channels:2\r\n";
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            // node 0: healthy
            step(0, &[b"ROLE"], Ok(Reply::Simple("master".into()))),
            step(0, &[b"DBSIZE"], Ok(Reply::Int(4))),
            step(0, &[b"INFO"], bulk(info)),
            step(0, &[b"CLUSTER", b"MYID"], bulk("id0")),
            step(
                0,
                &[b"FEDERATION", b"STATUS"],
                bulk(r#"{"federation_state":"CONNECTED"}"#),
            ),
            // node 1: ROLE fails at the socket → DOWN, the rest of its probes are skipped
            step(
                1,
                &[b"ROLE"],
                Err(BrowserError::Controller(
                    qihse_rs::controller::ControllerError::Transport(std::io::Error::from(
                        std::io::ErrorKind::ConnectionRefused,
                    )),
                )),
            ),
            // cluster summary from any node, then topology (twice: summary + slot owners)
            step(
                0,
                &[b"CLUSTER", b"INFO"],
                bulk("cluster_state:ok\r\ncluster_slots_assigned:16384\r\n"),
            ),
            step(0, &[b"CLUSTER", b"NODES"], bulk("")),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(slots("n0", 7100))),
        ],
    );
    let snapshot = serde_json::to_value(fleet::snapshot(&mut fleet)).unwrap();
    let nodes = snapshot["nodes"].as_array().unwrap();
    assert_eq!(nodes[0]["up"], true);
    assert_eq!(nodes[0]["role"], "master");
    assert_eq!(nodes[0]["dbsize"], 4);
    assert_eq!(nodes[0]["clients"], "3");
    assert_eq!(nodes[0]["version"], "1.2.3");
    assert_eq!(nodes[0]["pubsub_channels"], "2");
    assert_eq!(nodes[0]["id"], "id0");
    assert_eq!(nodes[0]["fed_state"], "CONNECTED");
    assert_eq!(nodes[0]["slots"], 16384);
    assert!(nodes[0]["latency_ms"].is_number());
    assert_eq!(nodes[1]["up"], false);
    assert_eq!(nodes[1]["error"]["error_class"], "DOWN");
    assert_eq!(nodes[1]["slots"], 0);
    assert_eq!(snapshot["cluster"]["cluster_state"], "ok");
    fleet.finished();
}

#[test]
fn snapshot_renders_a_federation_refusal_as_such() {
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![
            step(
                0,
                &[b"ROLE"],
                Ok(Reply::Array(vec![
                    Reply::Simple("slave".into()),
                    Reply::Bulk(b"n1".to_vec()),
                    Reply::Int(7101),
                ])),
            ),
            step(0, &[b"DBSIZE"], Ok(Reply::Int(0))),
            step(
                0,
                &[b"INFO"],
                Err(BrowserError::Server {
                    class: "NOPERM".into(),
                    message: "introspection is system-domain".into(),
                }),
            ),
            step(0, &[b"CLUSTER", b"MYID"], Ok(Reply::Nil)),
            step(
                0,
                &[b"FEDERATION", b"STATUS"],
                Err(BrowserError::Server {
                    class: "NOPERM".into(),
                    message: "tenant principals have no federation".into(),
                }),
            ),
            step(0, &[b"CLUSTER", b"INFO"], Ok(Reply::Int(1))),
            step(0, &[b"CLUSTER", b"NODES"], Ok(Reply::Nil)),
            step(0, &[b"CLUSTER", b"SLOTS"], Ok(Reply::Nil)),
        ],
    );
    let snapshot = serde_json::to_value(fleet::snapshot(&mut fleet)).unwrap();
    let node = &snapshot["nodes"][0];
    assert_eq!(node["up"], true);
    assert_eq!(node["role"], serde_json::json!(["slave", "n1", 7101]));
    assert_eq!(node["clients"], serde_json::Value::Null);
    assert!(node.get("id").is_none());
    assert_eq!(node["fed_state"], "tenant principals have no federation");
    assert_eq!(snapshot["cluster"], serde_json::json!({}));
    fleet.finished();
}

#[test]
fn federation_is_cached_briefly_and_relays_the_typed_error() {
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![step(0, &[b"FEDERATION", b"STATUS"], Err(denied("NOPERM")))],
    );
    let out = fleet::federation(&mut fleet);
    assert!(out["status"].is_null());
    assert_eq!(out["error"]["error_class"], "NOPERM");
    fleet.finished(); // authoritative: no failover to node 1

    let mut fleet = Script::new(
        &["n0:7100"],
        vec![step(
            0,
            &[b"FEDERATION", b"STATUS"],
            bulk(r#"{"federation_state":"DEGRADED"}"#),
        )],
    );
    let out = fleet::federation(&mut fleet);
    assert_eq!(out["status"]["federation_state"], "DEGRADED");
    assert!(out["error"].is_null());
    fleet.finished();

    let mut fleet = Script::new(
        &["n0:7100"],
        vec![step(0, &[b"FEDERATION", b"STATUS"], bulk("not json"))],
    );
    let out = fleet::federation(&mut fleet);
    assert_eq!(out["error"]["error_class"], "BRIDGE_CLIENT");
    fleet.finished();
}

#[test]
fn parse_helpers_match_python_shapes() {
    let kv = parse_kv_blob(
        "# comment\r\nredis_version:7.0\r\nconnected_clients:3\r\nnocolon\r\nempty:\r\n",
    );
    assert_eq!(kv.get("redis_version").map(String::as_str), Some("7.0"));
    assert_eq!(kv.get("connected_clients").map(String::as_str), Some("3"));
    assert_eq!(kv.get("empty").map(String::as_str), Some(""));
    assert!(!kv.contains_key("nocolon"));
    let line = parse_cluster_node_line("id0 127.0.0.1:7100 myself,master - 0 1 2 connected 0-10");
    assert_eq!(
        (line.id.as_str(), line.addr.as_str()),
        ("id0", "127.0.0.1:7100")
    );
    assert!(line.myself);
    assert_eq!(line.flags, ["myself", "master"]);
    assert!(line.master.is_none());
    assert_eq!(
        (
            line.ping_sent.as_deref(),
            line.pong_recv.as_deref(),
            line.config_epoch.as_deref()
        ),
        (Some("0"), Some("1"), Some("2"))
    );
    assert_eq!(line.link_state.as_deref(), Some("connected"));
    assert_eq!(line.slots, ["0-10"]);
    let replica = parse_cluster_node_line("id1 127.0.0.1:7101 slave,fail id0 0 0 7 disconnected");
    assert_eq!(replica.master.as_deref(), Some("id0"));
    assert!(!replica.myself && replica.slots.is_empty());
    let bare = parse_cluster_node_line("");
    assert_eq!((bare.id.as_str(), bare.addr.as_str()), ("?", "?"));
}

#[test]
fn seed_mapping_and_moved_retarget_only_match_seeds() {
    let seeds: Vec<NodeSpec> = ["n0:7100", "10.0.0.5:7101"]
        .iter()
        .map(|s| NodeSpec::parse(s).unwrap())
        .collect();
    assert_eq!(spec_for_addr(&seeds, "N0", 7100), Some(0));
    assert_eq!(spec_for_addr(&seeds, "10.0.0.5", 7101), Some(1));
    assert_eq!(spec_for_addr(&seeds, "10.0.0.5", 7102), None);
    assert_eq!(moved_retarget(&seeds, "1234 10.0.0.5:7101"), Some(1));
    assert_eq!(moved_retarget(&seeds, "MOVED 3999 10.0.0.5:7101"), Some(1));
    assert_eq!(moved_retarget(&seeds, "1234 10.0.0.9:7101"), None);
    assert_eq!(moved_retarget(&seeds, "1234"), None);
    assert_eq!(moved_retarget(&seeds, "1234 10.0.0.5:x"), None);
    assert!(NodeSpec::parse("host:+80").is_err());
    assert!(NodeSpec::parse("host:0").is_err());
    assert!(NodeSpec::parse("host:70000").is_err());
    assert!(NodeSpec::parse("bad host:80").is_err());
    assert!(NodeSpec::parse("host:80").is_ok());
    // Legacy --node accepts bare IPv6 literals; only a valid address may contain colons.
    let ipv6 = NodeSpec::parse("::1:7100").unwrap();
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.addr(), "::1:7100");
    assert!(SessionFleet::new(vec![ipv6], "low".into(), "secret".into()).is_ok());
    assert!(NodeSpec::parse("::not-an-ip:7100").is_err());
    assert!(NodeSpec::parse("[::1]:7100").is_err());
}

#[test]
fn healthy_indices_ping_each_seed() {
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![
            step(
                0,
                &[b"PING"],
                Err(BrowserError::Controller(
                    qihse_rs::controller::ControllerError::Closed,
                )),
            ),
            step(1, &[b"PING"], Ok(Reply::Simple("PONG".into()))),
        ],
    );
    assert_eq!(fleet::healthy_indices(&mut fleet), [1]);
    fleet.finished();
}

// ── actions ────────────────────────────────────────────────────────────────

#[test]
fn prepared_actions_are_exact_and_never_dispatched() {
    let seeds = [
        NodeSpec::parse("n0:7100").unwrap(),
        NodeSpec::parse("10.0.0.5:7101").unwrap(),
    ];
    let action_args = args(&[
        ("first", Arg::Int(0)),
        ("last", Arg::Int(100)),
        ("target", Arg::Text("10.0.0.5:7101".into())),
    ]);
    let prepared = prepare_action(&seeds, "moveslots", &action_args).unwrap();
    assert_eq!(prepared.canonical, "CLUSTER MOVESLOTS 0-100 10.0.0.5:7101");
    assert_eq!(
        prepared.wire,
        ["CLUSTER", "MOVESLOTS", "0-100", "10.0.0.5:7101"]
    );
    let mut bad = action_args.clone();
    bad.insert("target".into(), Arg::Text("evil.example:7101".into()));
    assert!(matches!(
        prepare_action(&seeds, "moveslots", &bad),
        Err(BrowserError::BadArg(_))
    ));
    bad.insert("target".into(), Arg::Text("n0:7100".into()));
    bad.insert("last".into(), Arg::Int(-1));
    assert!(matches!(
        prepare_action(&seeds, "moveslots", &bad),
        Err(BrowserError::BadArg(_))
    ));
    bad.insert("last".into(), Arg::Bool(true));
    assert!(matches!(
        prepare_action(&seeds, "moveslots", &bad),
        Err(BrowserError::BadArg(_))
    ));
    assert!(matches!(
        prepare_action(&seeds, "shutdown", &ActionArgs::new()),
        Err(BrowserError::UnknownAction)
    ));
    let trust = args(&[
        (
            "uuid",
            Arg::Text("abababab-abab-abab-abab-abababababab".into()),
        ),
        ("state", Arg::Text("TRUSTED".into())),
        ("result", Arg::Text("attested".into())),
    ]);
    assert_eq!(
        prepare_action(&seeds, "trust_set", &trust)
            .unwrap()
            .canonical,
        "FEDERATION TRUST.SET abababab-abab-abab-abab-abababababab TRUSTED attested"
    );
    let mut injected = trust;
    injected.insert("result".into(), Arg::Text("ok\nSHUTDOWN".into()));
    assert!(matches!(
        prepare_action(&seeds, "trust_set", &injected),
        Err(BrowserError::BadArg(_))
    ));
}

#[test]
fn frozen_action_arguments_reject_wrong_json_kinds_and_noncanonical_values() {
    let registry = ActionRegistry::builtins();
    let seeds = [NodeSpec::parse("n0:7100").unwrap()];
    let uuid = Arg::Text("abababab-abab-abab-abab-abababababab".into());
    let valid_approve = args(&[
        ("uuid", uuid.clone()),
        ("enrollment_epoch", Arg::Text("42".into())),
    ]);
    assert_eq!(
        registry
            .prepare_with_seeds(&seeds, "node_approve", &valid_approve)
            .unwrap()
            .canonical,
        "FEDERATION NODE.APPROVE abababab-abab-abab-abab-abababababab 42"
    );
    for invalid in [
        Arg::Int(42),
        Arg::Bool(true),
        Arg::Text("042".into()),
        Arg::Text("0".into()),
        Arg::Text("9223372036854775808".into()),
    ] {
        let bad = args(&[("uuid", uuid.clone()), ("enrollment_epoch", invalid)]);
        assert_eq!(
            registry
                .prepare_with_seeds(&seeds, "node_approve", &bad)
                .unwrap_err()
                .code,
            "BAD_ARG"
        );
    }
    let bad = args(&[("uuid", uuid.clone()), ("epoch", Arg::Text("42".into()))]);
    assert_eq!(
        registry
            .prepare_with_seeds(&seeds, "node_approve", &bad)
            .unwrap_err()
            .code,
        "BAD_ARG"
    );
    let lease = args(&[
        ("lease_id", uuid.clone()),
        ("ttl_ms", Arg::Int(1000)),
        (
            "expected_generation",
            Arg::Text("18446744073709551614".into()),
        ),
    ]);
    assert!(registry
        .prepare_with_seeds(&seeds, "lease_renew", &lease)
        .is_ok());
    for (field, value) in [
        ("ttl_ms", Arg::Text("1000".into())),
        ("expected_generation", Arg::Int(1)),
        ("expected_generation", Arg::Text("01".into())),
        (
            "expected_generation",
            Arg::Text("18446744073709551615".into()),
        ),
    ] {
        let mut bad = lease.clone();
        bad.insert(field.into(), value);
        assert_eq!(
            registry
                .prepare_with_seeds(&seeds, "lease_renew", &bad)
                .unwrap_err()
                .code,
            "BAD_ARG"
        );
    }
    for (name, fields) in [
        (
            "trust_set",
            args(&[
                ("uuid", uuid.clone()),
                ("state", Arg::Text("trusted".into())),
                ("result", Arg::Text("ok".into())),
            ]),
        ),
        (
            "ns_register",
            args(&[
                ("name", Arg::Text("test".into())),
                ("class", Arg::Text("local".into())),
            ]),
        ),
    ] {
        assert_eq!(
            registry
                .prepare_with_seeds(&seeds, name, &fields)
                .unwrap_err()
                .code,
            "BAD_ARG"
        );
    }
}

#[test]
fn registry_schema_covers_the_ten_builtins_with_enums() {
    let schema = ActionRegistry::builtins().schema();
    let names: Vec<&str> = schema.iter().map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "moveslots",
            "trust_set",
            "lease_release",
            "lease_renew",
            "fed_state",
            "node_approve",
            "node_revoke",
            "ns_register",
            "ns_unregister",
            "bgsave"
        ]
    );
    let fed_state = schema.iter().find(|a| a["name"] == "fed_state").unwrap();
    assert_eq!(
        fed_state["args"][0]["values"],
        serde_json::json!([
            "CONNECTED",
            "DEGRADED",
            "FENCED",
            "ISOLATED",
            "MAINTENANCE",
            "RECOVERING"
        ])
    );
    assert_eq!(fed_state["title"], "Set federation state");
    // Every other argument shape is refused with a typed error before any dial.
    let fleet = Script::new(&["n0:7100"], vec![]);
    let registry = ActionRegistry::builtins();
    let error = registry
        .prepare(
            &fleet,
            "fed_state",
            &args(&[("state", Arg::Text("nope".into()))]),
        )
        .unwrap_err();
    assert_eq!(
        (error.code, error.message.as_str()),
        ("BAD_ARG", "invalid federation state")
    );
    assert_eq!(
        registry
            .prepare(&fleet, "nope", &ActionArgs::new())
            .unwrap_err()
            .code,
        "UNKNOWN_ACTION"
    );
    assert_eq!(
        registry
            .prepare(
                &fleet,
                "node_approve",
                &args(&[("uuid", Arg::Text("xyz".into()))])
            )
            .unwrap_err()
            .code,
        "BAD_ARG"
    );
    assert_eq!(
        registry
            .prepare(
                &fleet,
                "fed_state",
                &args(&[("state", Arg::Text("CONNECTED".into()))])
            )
            .unwrap()
            .canonical,
        "FEDERATION STATE CONNECTED"
    );
    assert_eq!(
        registry
            .prepare(
                &fleet,
                "fed_state",
                &args(&[("state", Arg::Text("connected".into()))])
            )
            .unwrap()
            .canonical,
        "FEDERATION STATE connected"
    );
    fleet.finished();
}

#[test]
fn dispatch_relays_success_and_never_replays_after_possible_send() {
    let registry = ActionRegistry::builtins();
    let action_args = args(&[("state", Arg::Text("maintenance".into()))]);
    // success on the first node
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![step(
            0,
            &[b"FEDERATION", b"STATE", b"maintenance"],
            Ok(Reply::Simple("OK".into())),
        )],
    );
    let mut lines = Vec::new();
    let result = registry
        .dispatch(&mut fleet, "fed_state", &action_args, |line| {
            lines.push(line)
        })
        .unwrap();
    assert!(result.ok && result.reply == Some(serde_json::json!("OK")) && result.error.is_none());
    assert_eq!(result.command, "FEDERATION STATE maintenance");
    assert!(
        lines[0].contains("ACTION principal=low node=0 cmd=\"FEDERATION STATE maintenance\" -> ok")
    );
    fleet.finished();
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![step(
            0,
            &[b"FEDERATION", b"STATE", b"maintenance"],
            Ok(Reply::Simple("sensitive-reply".into())),
        )],
    );
    let mut log = Vec::new();
    let result = registry
        .dispatch(&mut fleet, "fed_state", &action_args, |line| log.push(line))
        .unwrap();
    assert_eq!(result.reply, Some(serde_json::json!("sensitive-reply")));
    assert!(
        !log[0].contains("sensitive-reply"),
        "action audit must not disclose reply payload"
    );
    fleet.finished();
    // NOPERM is authoritative: no failover, ok=false with the typed error
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![step(
            0,
            &[b"FEDERATION", b"STATE", b"maintenance"],
            Err(denied("NOPERM")),
        )],
    );
    let result = registry
        .dispatch(&mut fleet, "fed_state", &action_args, |_| {})
        .unwrap();
    assert!(!result.ok && result.reply.is_none());
    assert_eq!(result.error.map(|e| e.error_class), Some("NOPERM".into()));
    fleet.finished();
    // A transport failure is final: the mutation is not replayed on node 1.
    let mut fleet = Script::new(
        &["n0:7100", "n1:7101"],
        vec![step(
            0,
            &[b"FEDERATION", b"STATE", b"maintenance"],
            Err(BrowserError::Controller(
                qihse_rs::controller::ControllerError::Closed,
            )),
        )],
    );
    let result = registry
        .dispatch(&mut fleet, "fed_state", &action_args, |_| {})
        .unwrap();
    assert!(!result.ok && result.reply.is_none());
    assert_eq!(
        result.error.map(|e| e.error_class),
        Some("UNREACHABLE".into())
    );
    fleet.finished();
    // The transport error is relayed without a second same-seed attempt.
    let mut fleet = Script::new(
        &["n0:7100"],
        vec![step(
            0,
            &[b"FEDERATION", b"STATE", b"maintenance"],
            Err(BrowserError::Controller(
                qihse_rs::controller::ControllerError::Closed,
            )),
        )],
    );
    let result = registry
        .dispatch(&mut fleet, "fed_state", &action_args, |_| {})
        .unwrap();
    assert_eq!(
        result.error.map(|e| (e.error_class, e.message)),
        Some((
            "UNREACHABLE".into(),
            "connection closed by peer or previously failed; reconnect to continue".into()
        ))
    );
    fleet.finished();
}

#[test]
fn extra_actions_file_is_validated_hard() {
    let dir = std::env::temp_dir().join(format!("qihse-browser-extra-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("extra.json");
    std::fs::write(
        &path,
        r#"[
          {"command": ["REPL", "SET", "$node", "$mode"], "title": "Set replication mode",
           "params": {"node": {"type": "hex32"}, "mode": {"type": "enum", "values": ["async", "sync"]}}},
          {"command": ["federation", "event.trim", "$count"], "params": {"count": {"type": "int", "range": [0, 100000]}}}
        ]"#,
    )
    .unwrap();
    let mut registry = ActionRegistry::builtins();
    let mut lines = Vec::new();
    let added = registry.load_extra(&path, |line| lines.push(line)).unwrap();
    assert_eq!(added, 2);
    // The default name is Python's `"_".join(wire).lower()` — placeholders included.
    assert!(lines[0].contains("EXTRA-ACTION loaded 'repl_set_$node_$mode'"));
    let prepared = registry
        .prepare_with_seeds(
            &[NodeSpec::parse("n0:7100").unwrap()],
            "repl_set_$node_$mode",
            &args(&[
                ("node", Arg::Text("AB".repeat(16))),
                ("mode", Arg::Text("SYNC".into())),
            ]),
        )
        .unwrap();
    assert_eq!(
        prepared.canonical,
        format!("REPL SET {} SYNC", "ab".repeat(16))
    );
    let second = registry
        .prepare_with_seeds(
            &[],
            "federation_event.trim_$count",
            &args(&[("count", Arg::Int(500))]),
        )
        .unwrap();
    // Only the first token is uppercased (Python `t.upper() if j == 0`).
    assert_eq!(second.canonical, "FEDERATION event.trim 500");
    assert_eq!(
        registry
            .prepare_with_seeds(
                &[],
                "federation_event.trim_$count",
                &args(&[("count", Arg::Int(5_000_000))])
            )
            .unwrap_err()
            .code,
        "BAD_ARG"
    );
    let schema = registry.schema();
    assert_eq!(schema[10]["args"][0]["type"], "hex32");
    assert_eq!(
        schema[10]["args"][1]["values"],
        serde_json::json!(["async", "sync"])
    );
    assert_eq!(schema[11]["args"][0]["type"], "int");

    for (name, body, code) in [
        (
            "forbidden",
            r#"[{"command": ["shutdown"]}]"#,
            "FORBIDDEN_ACTION",
        ),
        (
            "duplicate",
            r#"[{"command": ["REPL", "X"]}, {"command": ["REPL", "Y"], "name": "bgsave"}]"#,
            "BAD_ACTION_FILE",
        ),
        ("not a list", r#"{"command": ["X"]}"#, "BAD_ACTION_FILE"),
        ("empty command", r#"[{"command": []}]"#, "BAD_ACTION_FILE"),
        (
            "non-string token",
            r#"[{"command": ["X", 5]}]"#,
            "BAD_ACTION_FILE",
        ),
        (
            "params not object",
            r#"[{"command": ["X"], "params": 5}]"#,
            "BAD_ACTION_FILE",
        ),
        (
            "bad range",
            r#"[{"command": ["X", "$n"], "params": {"n": {"type": "int", "range": [1]}}}]"#,
            "BAD_ACTION_FILE",
        ),
        (
            "non-string values",
            r#"[{"command": ["X", "$n"], "params": {"n": {"type": "enum", "values": [1]}}}]"#,
            "BAD_ACTION_FILE",
        ),
        (
            "name collision with builtin",
            r#"[{"command": ["X"], "name": "moveslots"}]"#,
            "BAD_ACTION_FILE",
        ),
        (
            "name wrong type",
            r#"[{"command": ["X"], "name": 7}]"#,
            "BAD_ACTION_FILE",
        ),
    ] {
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, body).unwrap();
        let mut registry = ActionRegistry::builtins();
        let error: ActionError = registry.load_extra(&path, |_| {}).unwrap_err();
        assert_eq!(error.code, code, "{name}: {error}");
    }
    // A placeholder without a spec is refused at preparation, not at load.
    std::fs::write(dir.join("missing.json"), r#"[{"command": ["X", "$n"]}]"#).unwrap();
    let mut registry = ActionRegistry::builtins();
    registry
        .load_extra(&dir.join("missing.json"), |_| {})
        .unwrap();
    let error = registry
        .prepare_with_seeds(&[], "x_$n", &ActionArgs::new())
        .unwrap_err();
    assert_eq!(
        (error.code, error.message.as_str()),
        ("BAD_ARG", "$n has no param spec in the action file")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ── real socket path ───────────────────────────────────────────────────────

#[test]
fn session_fleet_connect_seed_retries_once_and_treats_auth_refusal_as_final() {
    use mock_resp::{error, simple, Replies};
    // Node 0: nothing listens (connection refused); node 1 answers.
    let good = Replies::new(vec![simple("OK"), simple("PONG")]);
    let node = mock_resp::MockNode::start(good.handler());
    let dead_port = {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let mut fleet = SessionFleet::new(
        vec![
            NodeSpec::parse(&format!("127.0.0.1:{dead_port}")).unwrap(),
            NodeSpec::parse(&node.addr()).unwrap(),
        ],
        "low".into(),
        "pw".into(),
    )
    .unwrap()
    .with_timeout(2_000);
    assert_eq!(fleet.connect_seed().unwrap(), 1);
    assert!(matches!(fleet.call(1, &[b"PING"]), Ok(Reply::Simple(_))));
    assert_eq!(
        node.commands(),
        vec![vec!["AUTH", "low", "pw"], vec!["PING"]]
    );

    // Refused AUTH is final: no second seed is tried, every controller is closed.
    let refused = Replies::new(vec![error("NOAUTH", "invalid credentials")]);
    let node = mock_resp::MockNode::start(refused.handler());
    let mut fleet = SessionFleet::new(
        vec![
            NodeSpec::parse(&node.addr()).unwrap(),
            NodeSpec::parse(&format!("127.0.0.1:{dead_port}")).unwrap(),
        ],
        "low".into(),
        "wrong".into(),
    )
    .unwrap()
    .with_timeout(2_000);
    let error = fleet.connect_seed().unwrap_err();
    assert!(matches!(error, BrowserError::Server { ref class, .. } if class == "NOAUTH"));
    assert!(fleet.is_closed());
    assert_eq!(node.commands(), [["AUTH", "low", "wrong"]]);
}

#[test]
fn session_fleet_reconnects_once_on_a_dead_connection() {
    use mock_resp::{simple, text};
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Connection 1: AUTH ok, PING ok, then the node closes mid-command.
    // Connection 2: AUTH ok, PING ok.
    let seen = AtomicUsize::new(0);
    let node = mock_resp::MockNode::start(move |args, _| {
        let index = seen.fetch_add(1, Ordering::SeqCst);
        match (index, text(args, 0).as_str()) {
            (0 | 3, "AUTH") => Some(simple("OK")),
            (1 | 4, "PING") => Some(simple("PONG")),
            _ => None, // peer closes
        }
    });
    let mut fleet = SessionFleet::new(
        vec![NodeSpec::parse(&node.addr()).unwrap()],
        "low".into(),
        "pw".into(),
    )
    .unwrap()
    .with_timeout(2_000);
    assert_eq!(fleet.connect_seed().unwrap(), 0);
    assert!(matches!(fleet.call(0, &[b"PING"]), Ok(Reply::Simple(_))));
    // The node dropped the connection: one reconnect (re-AUTH) answers the retry.
    assert!(matches!(fleet.call(0, &[b"PING"]), Ok(Reply::Simple(_))));
    assert_eq!(
        node.commands(),
        vec![
            vec!["AUTH", "low", "pw"],
            vec!["PING"],
            vec!["PING"],
            vec!["AUTH", "low", "pw"],
            vec!["PING"]
        ]
    );
}

#[test]
fn session_fleet_does_not_retry_a_mutation_after_disconnect() {
    use mock_resp::{simple, text};
    let node = mock_resp::MockNode::start(move |args, _| {
        if text(args, 0) == "AUTH" {
            Some(simple("OK"))
        } else {
            None
        }
    });
    let mut fleet = SessionFleet::new(
        vec![NodeSpec::parse(&node.addr()).unwrap()],
        "low".into(),
        "pw".into(),
    )
    .unwrap()
    .with_timeout(2_000);
    assert_eq!(fleet.connect_seed().unwrap(), 0);
    let result = fleet.call_mutation(0, &[b"FEDERATION", b"STATE", b"maintenance"]);
    assert!(result.is_err());
    assert_eq!(
        node.commands(),
        vec![
            vec!["AUTH", "low", "pw"],
            vec!["FEDERATION", "STATE", "maintenance"]
        ]
    );
}

#[test]
fn session_fleet_caches_federation_status_briefly() {
    use mock_resp::Replies;
    // One AUTH and ONE FEDERATION STATUS: the second read is served from the
    // 5 s cache (a reply queue that ran dry would close the connection).
    let replies = Replies::new(vec![
        mock_resp::simple("OK"),
        mock_resp::bulk(r#"{"federation_state":"CONNECTED"}"#),
    ]);
    let node = mock_resp::MockNode::start(replies.handler());
    let mut fleet = SessionFleet::new(
        vec![NodeSpec::parse(&node.addr()).unwrap()],
        "low".into(),
        "pw".into(),
    )
    .unwrap()
    .with_timeout(2_000);
    assert_eq!(fleet.connect_seed().unwrap(), 0);
    assert_eq!(
        fleet.federation()["status"]["federation_state"],
        "CONNECTED"
    );
    assert_eq!(
        fleet.federation()["status"]["federation_state"],
        "CONNECTED"
    );
    assert_eq!(
        node.commands(),
        vec![vec!["AUTH", "low", "pw"], vec!["FEDERATION", "STATUS"]]
    );
}

#[test]
fn explicit_principal_required_before_any_network_call() {
    let seed = NodeSpec::parse("n0:7100").unwrap();
    assert!(SessionFleet::new(vec![], "u".into(), "p".into()).is_err());
    assert!(SessionFleet::new(vec![seed.clone()], "".into(), "p".into()).is_err());
    assert!(SessionFleet::new(vec![seed.clone()], "low".into(), "".into()).is_err());
    assert!(SessionFleet::new(vec![seed.clone()], "low\0op".into(), "p".into()).is_err());
    assert!(SessionFleet::new(
        vec![NodeSpec {
            host: "bad host".into(),
            port: 1
        }],
        "low".into(),
        "p".into()
    )
    .is_err());
    assert!(SessionFleet::new(vec![seed], "low".into(), "p".into()).is_ok());
}

#[test]
fn api_error_taxonomy_preserves_the_server_class() {
    let server = BrowserError::Server {
        class: "NOPERM".into(),
        message: "no".into(),
    };
    assert_eq!(
        fleet::api_error(&server),
        ApiError {
            error_class: "NOPERM".into(),
            message: "no".into()
        }
    );
    let refused = BrowserError::Controller(qihse_rs::controller::ControllerError::Transport(
        std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
    ));
    assert_eq!(fleet::api_error(&refused).error_class, "DOWN");
    let timeout = BrowserError::Controller(qihse_rs::controller::ControllerError::Timeout);
    assert_eq!(fleet::api_error(&timeout).error_class, "UNREACHABLE");
    let closed = BrowserError::Controller(qihse_rs::controller::ControllerError::Closed);
    assert_eq!(fleet::api_error(&closed).error_class, "UNREACHABLE");
    let protocol = BrowserError::Controller(qihse_rs::controller::ControllerError::Protocol(
        "bad".into(),
    ));
    assert_eq!(fleet::api_error(&protocol).error_class, "BRIDGE_CLIENT");
    assert_eq!(
        fleet::api_error(&BrowserError::UnseededOwner).error_class,
        "BRIDGE_CLIENT"
    );
}
