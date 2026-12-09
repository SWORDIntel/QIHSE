use qihse_rust::{CdcClient, CdcEvent, CdcOp};
use std::io::ErrorKind;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn high_data_subscription_fails_without_connection_or_callback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let client = CdcClient::new("127.0.0.1", listener.local_addr().unwrap().port());
    let calls = Arc::new(AtomicUsize::new(0));
    let callback_calls = Arc::clone(&calls);
    client.subscribe("classified.sci_records", move |_event| {
        callback_calls.fetch_add(1, Ordering::SeqCst);
    });

    let start = Instant::now();
    let error = client.start_blocking().unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(1), "CDC start blocked");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(matches!(listener.accept(), Err(ref error) if error.kind() == ErrorKind::WouldBlock),
        "CDC opened a connection before denying access");

    client.unsubscribe("classified.sci_records");
    client.stop();
    assert_eq!(client.start_blocking().unwrap_err().kind(), ErrorKind::Unsupported);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(matches!(listener.accept(), Err(ref error) if error.kind() == ErrorKind::WouldBlock));
}

#[test]
fn lsn_is_unavailable_not_fabricated_and_event_values_remain_local() {
    let client = CdcClient::new("127.0.0.1", 0);
    assert_eq!(client.get_lsn().unwrap_err().kind(), ErrorKind::Unsupported);
    let event = CdcEvent {
        op: CdcOp::Insert,
        table: "classified.sci_records".into(),
        key: b"id".to_vec(),
        old_value: None,
        new_value: Some(b"local-only".to_vec()),
        lsn: 42,
        timestamp: 123,
    };
    assert_eq!(event.op.as_str(), "insert");
    assert_eq!(event.lsn, 42);
    assert_eq!(client.get_lsn().unwrap_err().kind(), ErrorKind::Unsupported);
}
