use qihse_rust::{BsonValue, MongoClient, MongoConfig, MongoDocument, MongoError};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const SERVER_TEXT: &str = "protected-payload password-canary";

fn document(fields: impl IntoIterator<Item = (&'static str, BsonValue)>) -> MongoDocument {
    fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn success(fields: impl IntoIterator<Item = (&'static str, BsonValue)>) -> MongoDocument {
    let mut reply = document(fields);
    reply.insert("ok".into(), BsonValue::Int32(1));
    reply
}

fn bson(doc: &MongoDocument) -> Vec<u8> {
    bson_fields(&mut doc.iter().map(|(key, value)| (key.as_str(), value)))
}

fn bson_fields<'a>(fields: &mut dyn Iterator<Item = (&'a str, &'a BsonValue)>) -> Vec<u8> {
    let mut bytes = vec![0; 4];
    for (key, value) in fields {
        let (tag, data) = match value {
            BsonValue::Int32(n) => (0x10, n.to_le_bytes().to_vec()),
            BsonValue::Int64(n) => (0x12, n.to_le_bytes().to_vec()),
            BsonValue::Double(n) => (0x01, n.to_le_bytes().to_vec()),
            BsonValue::String(s) => {
                let mut data = ((s.len() + 1) as i32).to_le_bytes().to_vec();
                data.extend_from_slice(s.as_bytes());
                data.push(0);
                (0x02, data)
            }
            BsonValue::Document(d) => (0x03, bson(d)),
            BsonValue::Array(values) => {
                let array: Vec<_> = values.iter().enumerate()
                    .map(|(i, v)| (i.to_string(), v)).collect();
                (0x04, bson_fields(&mut array.iter().map(|(key, value)| (key.as_str(), *value))))
            }
            BsonValue::Boolean(b) => (0x08, vec![u8::from(*b)]),
            BsonValue::Null => (0x0a, vec![]),
            _ => panic!("unsupported mock BSON value"),
        };
        bytes.push(tag);
        bytes.extend_from_slice(key.as_bytes());
        bytes.push(0);
        bytes.extend(data);
    }
    bytes.push(0);
    let size = bytes.len() as i32;
    bytes[..4].copy_from_slice(&size.to_le_bytes());
    bytes
}

fn frame(request_id: i32, reply: &MongoDocument) -> Vec<u8> {
    let mut bytes = vec![0; 21];
    bytes[8..12].copy_from_slice(&request_id.to_le_bytes());
    bytes[12..16].copy_from_slice(&2013i32.to_le_bytes());
    bytes.extend(bson(reply));
    let size = bytes.len() as i32;
    bytes[..4].copy_from_slice(&size.to_le_bytes());
    bytes
}

fn read_request(stream: &mut TcpStream) -> i32 {
    let mut header = [0; 16];
    stream.read_exact(&mut header).expect("mock request header");
    let size = i32::from_le_bytes(header[..4].try_into().unwrap());
    assert!((26..=16 * 1024 * 1024).contains(&size));
    let mut body = vec![0; size as usize - 16];
    stream.read_exact(&mut body).expect("mock request body");
    i32::from_le_bytes(header[4..8].try_into().unwrap())
}

fn send_reply(stream: &mut TcpStream, reply: &MongoDocument) {
    let id = read_request(stream);
    stream.write_all(&frame(id, reply)).expect("mock reply");
}

fn assert_closed(stream: &mut TcpStream) {
    let mut byte = [0];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        _ => panic!("invalidated client reused its connection or kept it open"),
    }
}

fn mock(handler: impl FnOnce(TcpStream) + Send + 'static) -> (MongoClient, JoinHandle<()>) {
    mock_timeout(Duration::from_secs(2), handler)
}

fn mock_timeout(timeout: Duration, handler: impl FnOnce(TcpStream) + Send + 'static)
    -> (MongoClient, JoinHandle<()>)
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("loopback mock bind");
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("mock accept");
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        send_reply(&mut stream, &success([])); // authenticate
        handler(stream);
    });
    let client = MongoConfig::new("127.0.0.1", port, "mock-user", "password-canary")
        .allow_plaintext_loopback()
        .timeout(timeout)
        .connect().unwrap_or_else(|_| panic!("mock authentication failed"));
    (client, server)
}

fn assert_safe(error: &MongoError) {
    for text in ["protected-payload", "password-canary"] {
        assert!(!error.message.contains(text), "error disclosed server text");
        assert!(!format!("{error:?}").contains(text), "debug error disclosed server text");
        assert!(!error.to_string().contains(text), "display error disclosed server text");
    }
}

fn rejected(reply: MongoDocument, operation: impl FnOnce(&MongoClient) -> Result<(), MongoError>) {
    let (client, server) = mock(move |mut stream| {
        send_reply(&mut stream, &reply);
        assert_closed(&mut stream);
    });
    let clone = client.database("db");
    let error = operation(&client).err().expect("malformed result must fail");
    assert_safe(&error);
    assert_eq!(client.ping().unwrap_err().message, "MongoDB connection invalidated");
    assert_eq!(clone.command("ping", BsonValue::Int32(1), vec![]).unwrap_err().message,
        "MongoDB connection invalidated");
    server.join().expect("mock server");
}

fn insert_one(client: &MongoClient) -> Result<(), MongoError> {
    client.database("db").collection("records").insert_one(MongoDocument::new()).map(|_| ())
}

fn insert_many(client: &MongoClient) -> Result<(), MongoError> {
    client.database("db").collection("records")
        .insert_many(vec![MongoDocument::new(), MongoDocument::new()]).map(|_| ())
}

fn count(client: &MongoClient) -> Result<(), MongoError> {
    client.database("db").collection("records").count_documents(MongoDocument::new()).map(|_| ())
}

fn delete(client: &MongoClient) -> Result<(), MongoError> {
    client.database("db").collection("records").delete_one(MongoDocument::new()).map(|_| ())
}

fn update(client: &MongoClient) -> Result<(), MongoError> {
    client.database("db").collection("records")
        .update_one(MongoDocument::new(), MongoDocument::new()).map(|_| ())
}

fn find(client: &MongoClient) -> Result<(), MongoError> {
    client.database("db").collection("records").find(MongoDocument::new()).map(|_| ())
}

fn cursor_reply(cursor: MongoDocument) -> MongoDocument {
    success([("cursor", BsonValue::Document(cursor))])
}

fn empty_cursor() -> MongoDocument {
    document([
        ("id", BsonValue::Int64(0)),
        ("ns", BsonValue::String("db.records".into())),
        ("firstBatch", BsonValue::Array(vec![])),
    ])
}

#[test]
fn partial_delayed_reply_invalidates_connection_and_existing_clones() {
    for partial in [2, 8, 25] {
        let (release, delayed) = mpsc::channel();
        let (client, server) = mock_timeout(Duration::from_millis(150), move |mut stream| {
            let id = read_request(&mut stream);
            let mut reply = frame(id, &success([]));
            reply[12..16].copy_from_slice(&2004i32.to_le_bytes());
            stream.write_all(&reply[..partial]).unwrap();
            delayed.recv_timeout(Duration::from_secs(3)).unwrap();
            // A stale completion must never be consumed as a later command's reply.
            let _ = stream.write_all(&reply[partial..]);
            assert_closed(&mut stream);
        });
        let clone = client.database("db");
        assert_safe(&client.ping().unwrap_err());
        release.send(()).unwrap();
        assert_eq!(client.ping().unwrap_err().message, "MongoDB connection invalidated");
        assert_eq!(clone.command("ping", BsonValue::Int32(1), vec![]).unwrap_err().message,
            "MongoDB connection invalidated");
        server.join().expect("delayed mock server");
    }
}

#[test]
fn truncated_reply_invalidates_connection_and_existing_clones() {
    let (client, server) = mock(|mut stream| {
        let id = read_request(&mut stream);
        stream.write_all(&frame(id, &success([]))[..23]).unwrap();
    });
    let clone = client.database("db");
    assert_safe(&client.ping().unwrap_err());
    assert_eq!(clone.command("ping", BsonValue::Int32(1), vec![]).unwrap_err().message,
        "MongoDB connection invalidated");
    server.join().unwrap();
}

#[test]
fn malformed_frames_invalidate_connection_without_consuming_stale_replies() {
    for case in 0..9 {
        let (client, server) = mock(move |mut stream| {
            let id = read_request(&mut stream);
            let mut reply = frame(id, &success([]));
            match case {
                0 => reply[..4].copy_from_slice(&25i32.to_le_bytes()),
                1 => reply[..4].copy_from_slice(&(16 * 1024 * 1024 + 1i32).to_le_bytes()),
                2 => reply[8..12].copy_from_slice(&(id + 1).to_le_bytes()),
                3 => reply[12..16].copy_from_slice(&2004i32.to_le_bytes()),
                4 => reply[16..20].copy_from_slice(&2u32.to_le_bytes()),
                5 => reply[20] = 1,
                6 => *reply.last_mut().unwrap() = 1,
                7 => reply[21..25].copy_from_slice(&5i32.to_le_bytes()),
                8 => reply[..4].copy_from_slice(&(-1i32).to_le_bytes()),
                _ => unreachable!(),
            }
            reply.extend(frame(id + 1, &success([])));
            stream.write_all(&reply).unwrap();
            assert_closed(&mut stream);
        });
        let clone = client.database("db");
        assert_safe(&client.ping().unwrap_err());
        assert_eq!(client.ping().unwrap_err().message, "MongoDB connection invalidated");
        assert_eq!(clone.command("ping", BsonValue::Int32(1), vec![]).unwrap_err().message,
            "MongoDB connection invalidated");
        server.join().expect("malformed frame mock");
    }
}

#[test]
fn missing_or_invalid_ok_invalidates_connection() {
    rejected(document([]), |client| client.ping().map(|_| ()));
    rejected(document([
        ("ok", BsonValue::Int32(0)),
        ("code", BsonValue::String(SERVER_TEXT.into())),
    ]), |client| client.ping().map(|_| ()));
    for value in [BsonValue::Null, BsonValue::Boolean(true), BsonValue::Int32(2),
        BsonValue::Int32(-1), BsonValue::Double(0.5), BsonValue::Double(f64::NAN),
        BsonValue::String(SERVER_TEXT.into())] {
        rejected(document([("ok", value)]), |client| client.ping().map(|_| ()));
    }
}

#[test]
fn insert_requires_exact_acknowledged_count() {
    rejected(success([]), insert_one);
    rejected(success([]), insert_many);
    for n in [BsonValue::Int32(0), BsonValue::Int32(2), BsonValue::Int32(-1),
        BsonValue::Double(0.5), BsonValue::String(SERVER_TEXT.into())] {
        rejected(success([("n", n)]), insert_one);
    }
    for n in [0, 1, 3] {
        rejected(success([("n", BsonValue::Int32(n))]), insert_many);
    }
}

#[test]
fn count_delete_update_reject_missing_invalid_and_impossible_counts() {
    let operations: [fn(&MongoClient) -> Result<(), MongoError>; 3] = [count, delete, update];
    for operation in operations {
        rejected(success([]), operation);
        for n in [BsonValue::Int32(-1), BsonValue::Int64(-1), BsonValue::Double(0.5),
            BsonValue::Double(f64::INFINITY), BsonValue::Double(f64::NAN),
            BsonValue::Double(18_446_744_073_709_551_616.0),
            BsonValue::String(SERVER_TEXT.into()), BsonValue::Null, BsonValue::Boolean(false)] {
            rejected(success([("n", n), ("nModified", BsonValue::Int32(0))]), operation);
        }
    }
    rejected(success([("n", BsonValue::Int32(0))]), update);
    rejected(success([("nModified", BsonValue::Int32(0))]), update);
    for modified in [BsonValue::Int32(-1), BsonValue::Double(0.5), BsonValue::Null,
        BsonValue::String(SERVER_TEXT.into()), BsonValue::Int32(2)] {
        rejected(success([("n", BsonValue::Int32(1)), ("nModified", modified)]), update);
    }
    rejected(success([("n", BsonValue::Int32(2))]), delete);
    rejected(success([("n", BsonValue::Int32(2)), ("nModified", BsonValue::Int32(0))]), update);
}

#[test]
fn well_formed_command_and_write_errors_are_sanitized_and_preserve_connection() {
    let error_doc = document([
        ("code", BsonValue::Int32(13)),
        ("errmsg", BsonValue::String(SERVER_TEXT.into())),
    ]);
    let replies = [
        document([("ok", BsonValue::Int32(0)), ("code", BsonValue::Int32(13)),
            ("errmsg", BsonValue::String(SERVER_TEXT.into()))]),
        success([("n", BsonValue::Int32(1)),
            ("writeErrors", BsonValue::Array(vec![BsonValue::Document(error_doc.clone())]))]),
        success([("n", BsonValue::Int32(1)),
            ("writeConcernError", BsonValue::Document(error_doc))]),
    ];
    for reply in replies {
        let (client, server) = mock(move |mut stream| {
            send_reply(&mut stream, &reply);
            send_reply(&mut stream, &success([]));
        });
        let clone = client.database("db");
        let error = insert_one(&client).unwrap_err();
        assert_eq!(error.code, Some(13));
        assert_safe(&error);
        assert!(clone.command("ping", BsonValue::Int32(1), vec![]).is_ok());
        server.join().unwrap();
    }
}

#[test]
fn malformed_write_error_fields_fail_closed() {
    for (key, value) in [
        ("writeErrors", BsonValue::Null),
        ("writeErrors", BsonValue::Array(vec![BsonValue::String(SERVER_TEXT.into())])),
        ("writeErrors", BsonValue::Array(vec![BsonValue::Document(document([]))])),
        ("writeConcernError", BsonValue::Null),
        ("writeConcernError", BsonValue::Document(document([]))),
    ] {
        rejected(success([("n", BsonValue::Int32(1)), (key, value)]), insert_one);
    }
}

#[test]
fn cursor_requires_zero_id_matching_namespace_and_document_batch() {
    rejected(success([]), find);
    rejected(success([("cursor", BsonValue::Null)]), find);
    for key in ["id", "ns", "firstBatch"] {
        let mut cursor = empty_cursor();
        cursor.remove(key);
        rejected(cursor_reply(cursor), find);
    }
    for (key, value) in [
        ("id", BsonValue::Int64(1)), ("id", BsonValue::Int64(-1)),
        ("id", BsonValue::Double(0.0)), ("id", BsonValue::String(SERVER_TEXT.into())),
        ("ns", BsonValue::Null), ("ns", BsonValue::String(String::new())),
        ("ns", BsonValue::String("other.records".into())),
        ("firstBatch", BsonValue::Document(document([]))),
        ("firstBatch", BsonValue::Array(vec![BsonValue::String(SERVER_TEXT.into())])),
    ] {
        let mut cursor = empty_cursor();
        cursor.insert(key.into(), value);
        rejected(cursor_reply(cursor), find);
    }
    let mut cursor = empty_cursor();
    cursor.insert("firstBatch".into(), BsonValue::Array(vec![
        BsonValue::Document(document([])), BsonValue::Document(document([])),
    ]));
    rejected(cursor_reply(cursor), |client| client.database("db").collection("records")
        .find_one(document([])).map(|_| ()));
}

#[test]
fn list_collections_rejects_invalid_namespace_and_entry_shape() {
    for ns in ["db", "db.$cmd.listCollections"] {
        let mut cursor = empty_cursor();
        cursor.insert("ns".into(), BsonValue::String(ns.into()));
        cursor.insert("firstBatch".into(), BsonValue::Array(vec![BsonValue::Document(document([]))]));
        rejected(cursor_reply(cursor), |client| client.database("db").list_collection_names().map(|_| ()));
    }
    rejected(cursor_reply(empty_cursor()), |client| client.database("db").list_collection_names().map(|_| ()));
}

#[test]
fn valid_result_shapes_and_local_input_errors_preserve_connection() {
    let (client, server) = mock(|mut stream| {
        send_reply(&mut stream, &success([])); // ping after local encoding failure
        send_reply(&mut stream, &success([("n", BsonValue::Int32(1)), ("writeErrors", BsonValue::Array(vec![]))]));
        send_reply(&mut stream, &success([("n", BsonValue::Int64(2))]));
        send_reply(&mut stream, &success([("n", BsonValue::Double(3.0))]));
        send_reply(&mut stream, &success([("n", BsonValue::Int32(0))]));
        send_reply(&mut stream, &success([("n", BsonValue::Int32(1)), ("nModified", BsonValue::Int64(0))]));
        send_reply(&mut stream, &cursor_reply(empty_cursor()));
        let mut cursor = empty_cursor();
        cursor.insert("firstBatch".into(), BsonValue::Array(vec![BsonValue::Document(document([
            ("visible", BsonValue::Boolean(true)),
        ]))]));
        send_reply(&mut stream, &cursor_reply(cursor));
        for ns in ["db", "db.$cmd.listCollections"] {
            let mut cursor = empty_cursor();
            cursor.insert("ns".into(), BsonValue::String(ns.into()));
            cursor.insert("firstBatch".into(), BsonValue::Array(vec![BsonValue::Document(document([
                ("name", BsonValue::String("records".into())),
            ]))]));
            send_reply(&mut stream, &cursor_reply(cursor));
        }
    });
    let db = client.database("db");
    assert!(db.command("ping", BsonValue::String("bad\0value".into()), vec![]).is_err());
    assert!(client.ping().unwrap());
    insert_one(&client).unwrap();
    insert_many(&client).unwrap();
    assert_eq!(db.collection("records").count_documents(document([])).unwrap(), 3);
    delete(&client).unwrap();
    update(&client).unwrap();
    assert!(db.collection("records").find_one(document([])).unwrap().is_none());
    assert_eq!(db.collection("records").find(document([])).unwrap().count(), 1);
    for _ in 0..2 {
        assert_eq!(db.list_collection_names().unwrap(), vec!["records"]);
    }
    server.join().unwrap();
}

#[test]
fn duplicate_fields_and_noncanonical_array_indices_invalidate_connection() {
    for duplicate in [true, false] {
        let (client, server) = mock(move |mut stream| {
            let id = read_request(&mut stream);
            let ok = BsonValue::Int32(1);
            let payload = if duplicate {
                bson_fields(&mut [("ok", &ok), ("ok", &ok)].into_iter())
            } else {
                // Encode an array whose first element is indexed "1", not "0".
                let array = bson_fields(&mut [("1", &ok)].into_iter());
                let mut payload = bson_fields(&mut [("ok", &ok)].into_iter());
                payload.pop();
                payload.extend_from_slice(b"\x04unexpected\0");
                payload.extend(array);
                payload.push(0);
                let size = payload.len() as i32;
                payload[..4].copy_from_slice(&size.to_le_bytes());
                payload
            };
            let mut reply = frame(id, &success([]));
            reply.truncate(21);
            reply.extend(payload);
            let size = reply.len() as i32;
            reply[..4].copy_from_slice(&size.to_le_bytes());
            stream.write_all(&reply).unwrap();
            assert_closed(&mut stream);
        });
        assert_safe(&client.ping().unwrap_err());
        assert_eq!(client.ping().unwrap_err().message, "MongoDB connection invalidated");
        server.join().unwrap();
    }
}

#[test]
fn authentication_errors_never_echo_server_text_or_credentials() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        send_reply(&mut stream, &document([
            ("ok", BsonValue::Double(0.0)),
            ("code", BsonValue::Int32(18)),
            ("errmsg", BsonValue::String(SERVER_TEXT.into())),
        ]));
        assert_closed(&mut stream);
    });
    let error = MongoConfig::new("127.0.0.1", port, "mock-user", "password-canary")
        .allow_plaintext_loopback().timeout(Duration::from_secs(2))
        .connect().err().expect("authentication must fail");
    assert_eq!(error.code, Some(18));
    assert_safe(&error);
    server.join().unwrap();
}

#[test]
fn plaintext_opt_in_and_loopback_restrictions_remain_fail_closed() {
    assert!(MongoConfig::new("127.0.0.1", 27017, "user", "password-canary").connect().is_err());
    assert!(MongoConfig::new("192.0.2.1", 27017, "user", "password-canary")
        .allow_plaintext_loopback().connect().is_err());
}

#[test]
fn mongo_connection_is_not_a_successful_unauthenticated_handle() {
    for host in ["127.0.0.1", "not-an-ip", "[malformed", ""] {
        let error = match MongoClient::connect(host, 27017) {
            Err(error) => error,
            Ok(_) => panic!("Mongo connection must not report success without authentication"),
        };
        assert_eq!(error.code, Some(MongoError::UNSUPPORTED_CODE));
        assert!(!error.to_string().contains("protected-payload"));
    }
}

#[test]
fn local_bson_accessors_remain_available() {
    let mut doc = MongoDocument::new();
    doc.insert("label".into(), BsonValue::String("local".into()));
    doc.insert("number".into(), BsonValue::Int32(42));
    assert_eq!(doc["label"].as_str(), Some("local"));
    assert_eq!(doc["number"].as_i32(), Some(42));
    assert_eq!(doc["label"].as_i32(), None);
}
