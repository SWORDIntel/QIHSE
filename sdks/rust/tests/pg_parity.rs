//! Loopback-only PostgreSQL protocol checks; no production server or protected payload.
use qihse_rust::client::{SqlErrorKind, SqlState};
use qihse_rust::{Config, NoTls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration};

async fn startup(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    let length = socket.read_u32().await.unwrap();
    assert!((8..4096).contains(&length));
    let mut body = vec![0; length as usize - 4];
    socket.read_exact(&mut body).await.unwrap();
    assert_eq!(&body[..4], &[0, 3, 0, 0]);
    body
}

#[tokio::test]
async fn ready_without_authentication_does_not_create_client() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            startup(&mut socket).await;
            socket.write_all(b"Z\0\0\0\x05I").await.unwrap();
        });
        assert!(Config::new().host("127.0.0.1").port(port).disable_tls()
            .connect(NoTls).await.is_err());
        server.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn denied_query_retains_sqlstate_without_disclosing_protected_row() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let body = startup(&mut socket).await;
            assert!(body.windows(b"user\0guest\0".len()).any(|w| w == b"user\0guest\0"));
            socket.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I").await.unwrap();
            assert_eq!(socket.read_u8().await.unwrap(), b'Q');
            let length = socket.read_u32().await.unwrap();
            assert!((5..4096).contains(&length));
            let mut query = vec![0; length as usize - 4];
            socket.read_exact(&mut query).await.unwrap();
            assert_eq!(&query, b"SELECT note FROM protected_records\0");
            // ErrorResponse: SQLSTATE 42501, with no DataRow or protected value.
            let fields = b"SERROR\0C42501\0Mclassification/SCI denied\0\0";
            socket.write_u8(b'E').await.unwrap();
            socket.write_u32(fields.len() as u32 + 4).await.unwrap();
            socket.write_all(fields).await.unwrap();
            socket.write_all(b"Z\0\0\0\x05I").await.unwrap();
        });
        let (client, connection) = Config::new().host("127.0.0.1").port(port)
            .user("guest").disable_tls().connect(NoTls).await.unwrap();
        let driver = tokio::spawn(connection);
        let error = match client.simple_query("SELECT note FROM protected_records").await {
            Err(error) => error,
            Ok(_) => panic!("denied query returned a result"),
        };
        assert!(!error.to_string().contains("PROTECTED-ROW"));
        let state = SqlState::from_io(&error).expect("server denial retains SQLSTATE");
        assert_eq!(state.code(), "42501");
        assert_eq!(state.kind(), SqlErrorKind::PermissionDenied);
        drop(client);
        server.await.unwrap();
        let _ = driver.await;
    }).await.unwrap();
}

/// SQLSTATE from a denied query must be extractable without manual downcast.
#[tokio::test]
async fn sqlstate_extracted_from_io_error_on_denied_classification_query() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            startup(&mut socket).await;
            socket.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I").await.unwrap();
            assert_eq!(socket.read_u8().await.unwrap(), b'Q');
            let length = socket.read_u32().await.unwrap();
            assert!((5..4096).contains(&length));
            let mut query = vec![0; length as usize - 4];
            socket.read_exact(&mut query).await.unwrap();
            // ErrorResponse: SQLSTATE 42501 (permission denied / classification)
            let fields = b"SERROR\0C42501\0Mclassification/SCI denied\0\0";
            socket.write_u8(b'E').await.unwrap();
            socket.write_u32(fields.len() as u32 + 4).await.unwrap();
            socket.write_all(fields).await.unwrap();
            socket.write_all(b"Z\0\0\0\x05I").await.unwrap();
        });
        let (client, connection) = Config::new().host("127.0.0.1").port(port)
            .user("guest").disable_tls().connect(NoTls).await.unwrap();
        let driver = tokio::spawn(connection);
        let error = match client.simple_query("SELECT secret FROM classified_data").await {
            Err(e) => e,
            Ok(_) => panic!("denied query returned rows"),
        };
        // Must NOT leak any protected payload through the error string.
        assert!(!error.to_string().to_lowercase().contains("secret"));
        // SqlState::from_io must recover the server SQLSTATE.
        let state = SqlState::from_io(&error).expect("SQLSTATE present on denied query");
        assert_eq!(state.code(), "42501");
        assert_eq!(state.kind(), SqlErrorKind::PermissionDenied);
        drop(client);
        server.await.unwrap();
        let _ = driver.await;
    }).await.unwrap();
}
