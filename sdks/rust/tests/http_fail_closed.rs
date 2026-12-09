use qihse_rust::{HttpClient, HttpError, HttpMethod, HttpResponse};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn unauthenticated_http_requests_never_connect_or_disclose_data() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = HttpClient::new("127.0.0.1", port).timeout(Duration::from_millis(50));
    let protected = "classified-payload";

    let denied = |result: Result<HttpResponse, HttpError>| {
        let error = match result {
            Err(error) => error,
            Ok(response) => panic!("unauthenticated HTTP returned status {} and body {:?}", response.status, response.body),
        };
        assert_eq!(error.status, 0);
        assert!(error.message.contains("authenticated authorization"));
        assert!(!error.to_string().contains(protected));
        assert!(matches!(listener.accept(), Err(ref error) if error.kind() == ErrorKind::WouldBlock),
                "HTTP client opened a connection before denying access");
    };

    denied(client.get("/records"));
    denied(client.get("/records/classified-id"));
    denied(client.request(HttpMethod::Get, "/records/classified-id", None));
    denied(client.request(HttpMethod::Patch, "/records/classified-id", Some(b"edit")));
    denied(client.post("/records", b"write"));
    denied(client.put("/records/classified-id", b"write"));
    denied(client.delete("/records/classified-id"));

    // Even malformed or non-resolvable hosts must yield the same local denial.
    denied(HttpClient::new("not-an-ip.invalid", port).get("/records/classified-id"));
}

#[test]
fn response_helpers_are_local_and_unchanged() {
    let ok = HttpResponse { status: 200, headers: HashMap::new(), body: b"local".to_vec() };
    assert!(ok.ok());
    assert_eq!(ok.text(), "local");
    assert!(ok.raise_for_status().is_ok());

    let denied = HttpResponse { status: 403, headers: HashMap::new(), body: b"denied".to_vec() };
    assert!(!denied.ok());
    let error = denied.raise_for_status().unwrap_err();
    assert_eq!(error.status, 403);
    assert_eq!(error.message, "denied");
}
