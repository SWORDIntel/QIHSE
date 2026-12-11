//! Loopback-only cursor tests with a synthetic authenticated guest; no production data.
use qihse_rust::client::SqlState;
use qihse_rust::pg_cursor::ColumnDescription;
use qihse_rust::{Client, Config, NoTls, PgCursor};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Duration};

#[tokio::test]
async fn disconnected_and_closed_cursor_fail_without_retaining_rows() {
    let client = Client::new();
    let mut cursor: PgCursor<'_> = client.cursor();
    assert_eq!(cursor.arraysize, 100);
    assert_eq!(cursor.rowcount(), -1);
    assert!(cursor.description().is_none());
    assert!(!cursor.is_closed());
    assert_eq!(cursor.set_arraysize(0).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(cursor.arraysize, 100);
    cursor.set_arraysize(25).unwrap();
    assert_eq!(cursor.arraysize, 25);
    assert_eq!(cursor.execute("SELECT 1", &[]).await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(cursor.rowcount(), -1);
    assert!(cursor.description().is_none());
    assert_eq!(cursor.execute_dml("INSERT INTO t VALUES ($1)", &[&1i32]).await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(cursor.rowcount(), -1);
    assert!(cursor.description().is_none());
    assert_eq!(cursor.executemany("INSERT INTO t VALUES ($1)", &[&[&1i32]]).await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(cursor.rowcount(), -1);
    assert!(cursor.description().is_none());
    assert!(cursor.fetchone().unwrap().is_none());
    assert!(cursor.fetchmany(None).unwrap().is_empty());
    assert!(cursor.fetchall().unwrap().is_empty());
    cursor.close();
    assert!(cursor.is_closed());
    cursor.close();
    assert!(cursor.is_closed());
    assert_eq!(cursor.rowcount(), -1);
    assert!(cursor.description().is_none());
    assert_eq!(cursor.execute("SELECT 1", &[]).await.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(cursor.execute_dml("INSERT INTO t VALUES (1)", &[]).await.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(cursor.executemany("INSERT INTO t VALUES (1)", &[&[]]).await.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(cursor.fetchone().unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(cursor.fetchmany(Some(1)).unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(cursor.fetchall().unwrap_err().kind(), io::ErrorKind::NotConnected);
}

async fn frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let tag = stream.read_u8().await.unwrap();
    let size = stream.read_u32().await.unwrap();
    assert!((4..4096).contains(&size));
    let mut body = vec![0; size as usize - 4];
    stream.read_exact(&mut body).await.unwrap();
    (tag, body)
}

async fn send(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    stream.write_u8(tag).await.unwrap();
    stream.write_u32((body.len() + 4) as u32).await.unwrap();
    stream.write_all(body).await.unwrap();
}

async fn until_sync(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut messages = Vec::new();
    loop {
        let message = frame(stream).await;
        if message.0 == b'S' { return messages; }
        messages.push(message);
        assert!(messages.len() < 8);
    }
}

#[tokio::test]
async fn denied_high_data_clears_previous_public_rows() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let startup_len = socket.read_u32().await.unwrap();
            let mut startup = vec![0; startup_len as usize - 4];
            socket.read_exact(&mut startup).await.unwrap();
            assert!(startup.windows(b"user\0guest\0".len()).any(|v| v == b"user\0guest\0"));
            send(&mut socket, b'R', &[0, 0, 0, 0]).await;
            send(&mut socket, b'Z', b"I").await;

            for (sql, denied) in [(b"SELECT note FROM public_records".as_slice(), false),
                                  (b"SELECT note FROM classified_records".as_slice(), true)] {
                let prepare = loop {
                    let messages = until_sync(&mut socket).await;
                    if messages.iter().any(|(tag, _)| *tag == b'P') { break messages; }
                    assert!(messages.iter().all(|(tag, _)| *tag == b'C'));
                    send(&mut socket, b'3', b"").await; // CloseComplete
                    send(&mut socket, b'Z', b"I").await;
                };
                assert!(prepare.iter().any(|(tag, body)| *tag == b'P' && body.windows(sql.len() + 1)
                    .any(|part| part == [sql, b"\0"].concat())));
                if denied {
                    send(&mut socket, b'E', b"SERROR\0C42501\0Mclassification/SCI denied\0\0").await;
                    send(&mut socket, b'Z', b"I").await;
                    continue;
                }
                send(&mut socket, b'1', b"").await; // ParseComplete
                send(&mut socket, b't', &[0, 0]).await; // no parameters
                let mut column = b"note\0".to_vec();
                column.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff,
                                           0xff, 0xff, 0xff, 0xff, 0, 0]);
                let mut description = vec![0, 1];
                description.extend_from_slice(&column);
                send(&mut socket, b'T', &description).await;
                send(&mut socket, b'Z', b"I").await;
                let run = until_sync(&mut socket).await;
                assert!(run.iter().any(|(tag, _)| *tag == b'B'));
                assert!(run.iter().any(|(tag, _)| *tag == b'E'));
                send(&mut socket, b'2', b"").await; // BindComplete
                let mut row = vec![0, 1, 0, 0, 0, 6];
                row.extend_from_slice(b"public");
                send(&mut socket, b'D', &row).await;
                send(&mut socket, b'D', &row).await;
                send(&mut socket, b'D', &row).await;
                send(&mut socket, b'C', b"SELECT 3\0").await;
                send(&mut socket, b'Z', b"I").await;
            }
        });
        let (client, connection) = Config::new().host("127.0.0.1").port(port)
            .user("guest").disable_tls().connect(NoTls).await.unwrap();
        let driver = tokio::spawn(connection);
        let mut cursor = client.cursor();
        cursor.execute("SELECT note FROM public_records", &[]).await.unwrap();
        assert_eq!(cursor.rowcount(), 3);
        assert_eq!(
            cursor.description(),
            Some(
                [ColumnDescription {
                    name: "note".to_string(),
                    type_name: "text".to_string(),
                    type_oid: 25,
                }]
                .as_slice()
            )
        );
        assert!(cursor.fetchmany(Some(0)).unwrap().is_empty());
        assert_eq!(cursor.fetchone().unwrap().unwrap().get::<_, &str>(0), "public");
        let error = cursor.execute("SELECT note FROM classified_records", &[]).await.unwrap_err();
        assert_eq!(SqlState::from_io(&error).unwrap().code(), "42501");
        assert!(!error.to_string().contains("PROTECTED"));
        assert_eq!(cursor.rowcount(), -1);
        assert!(cursor.description().is_none());
        assert!(cursor.fetchone().unwrap().is_none());
        assert!(cursor.fetchall().unwrap().is_empty());
        cursor.close();
        assert!(cursor.is_closed());
        assert_eq!(cursor.rowcount(), -1);
        assert!(cursor.description().is_none());
        assert_eq!(cursor.fetchmany(None).unwrap_err().kind(), io::ErrorKind::NotConnected);
        drop(cursor);
        drop(client);
        server.await.unwrap();
        let _ = driver.await;
    }).await.unwrap();
}

async fn next_non_close_sync(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    loop {
        let messages = until_sync(stream).await;
        if messages.iter().all(|(tag, _)| *tag == b'C') {
            send(stream, b'3', b"").await;
            send(stream, b'Z', b"I").await;
            continue;
        }
        return messages;
    }
}

#[tokio::test]
async fn dml_and_executemany_update_rowcount_and_clear_metadata() {
    timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let startup_len = socket.read_u32().await.unwrap();
            let mut startup = vec![0; startup_len as usize - 4];
            socket.read_exact(&mut startup).await.unwrap();
            send(&mut socket, b'R', &[0, 0, 0, 0]).await;
            send(&mut socket, b'Z', b"I").await;

            // 1. SELECT returning 1 row
            let prepare = next_non_close_sync(&mut socket).await;
            assert!(prepare.iter().any(|(tag, _)| *tag == b'P'));
            send(&mut socket, b'1', b"").await;
            send(&mut socket, b't', &[0, 0]).await;
            let mut col = b"note\0".to_vec();
            col.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0]);
            let mut desc = vec![0, 1];
            desc.extend_from_slice(&col);
            send(&mut socket, b'T', &desc).await;
            send(&mut socket, b'Z', b"I").await;
            let run = next_non_close_sync(&mut socket).await;
            assert!(run.iter().any(|(tag, _)| *tag == b'B'));
            send(&mut socket, b'2', b"").await; // BindComplete
            let mut row = vec![0, 1, 0, 0, 0, 6];
            row.extend_from_slice(b"public");
            send(&mut socket, b'D', &row).await;
            send(&mut socket, b'C', b"SELECT 1\0").await;
            send(&mut socket, b'Z', b"I").await;

            // 2. execute_dml (INSERT returning 2 affected rows)
            let prepare = next_non_close_sync(&mut socket).await;
            assert!(prepare.iter().any(|(tag, _)| *tag == b'P'));
            send(&mut socket, b'1', b"").await;
            send(&mut socket, b't', &[0, 1, 0, 0, 0, 23]).await;
            send(&mut socket, b'n', b"").await; // NoData
            send(&mut socket, b'Z', b"I").await;
            let run = next_non_close_sync(&mut socket).await;
            assert!(run.iter().any(|(tag, _)| *tag == b'B'));
            send(&mut socket, b'2', b"").await;
            send(&mut socket, b'C', b"INSERT 0 2\0").await;
            send(&mut socket, b'Z', b"I").await;

            // 3. executemany (2 param sets: 1 + 3 = 4 affected rows)
            for tag_resp in [b"UPDATE 1\0".as_slice(), b"UPDATE 3\0".as_slice()] {
                let prepare = next_non_close_sync(&mut socket).await;
                assert!(prepare.iter().any(|(tag, _)| *tag == b'P'));
                send(&mut socket, b'1', b"").await;
                send(&mut socket, b't', &[0, 1, 0, 0, 0, 23]).await;
                send(&mut socket, b'n', b"").await;
                send(&mut socket, b'Z', b"I").await;
                let run = next_non_close_sync(&mut socket).await;
                assert!(run.iter().any(|(tag, _)| *tag == b'B'));
                send(&mut socket, b'2', b"").await;
                send(&mut socket, b'C', tag_resp).await;
                send(&mut socket, b'Z', b"I").await;
            }

            // 4. executemany failing on 2nd param set
            let prepare1 = next_non_close_sync(&mut socket).await;
            assert!(prepare1.iter().any(|(tag, _)| *tag == b'P'));
            send(&mut socket, b'1', b"").await;
            send(&mut socket, b't', &[0, 1, 0, 0, 0, 23]).await;
            send(&mut socket, b'n', b"").await;
            send(&mut socket, b'Z', b"I").await;
            let run1 = next_non_close_sync(&mut socket).await;
            assert!(run1.iter().any(|(tag, _)| *tag == b'B'));
            send(&mut socket, b'2', b"").await;
            send(&mut socket, b'C', b"UPDATE 2\0").await;
            send(&mut socket, b'Z', b"I").await;

            let prepare2 = next_non_close_sync(&mut socket).await;
            assert!(prepare2.iter().any(|(tag, _)| *tag == b'P'));
            send(&mut socket, b'1', b"").await;
            send(&mut socket, b't', &[0, 1, 0, 0, 0, 23]).await;
            send(&mut socket, b'n', b"").await;
            send(&mut socket, b'Z', b"I").await;
            let run2 = next_non_close_sync(&mut socket).await;
            assert!(run2.iter().any(|(tag, _)| *tag == b'B'));
            send(&mut socket, b'E', b"SERROR\0C42501\0Mdenied\0\0").await;
            send(&mut socket, b'Z', b"I").await;

            // 5. SELECT returning 0 rows
            let prepare = next_non_close_sync(&mut socket).await;
            assert!(prepare.iter().any(|(tag, _)| *tag == b'P'));
            send(&mut socket, b'1', b"").await;
            send(&mut socket, b't', &[0, 0]).await;
            send(&mut socket, b'T', &desc).await;
            send(&mut socket, b'Z', b"I").await;
            let run = next_non_close_sync(&mut socket).await;
            assert!(run.iter().any(|(tag, _)| *tag == b'B'));
            send(&mut socket, b'2', b"").await;
            send(&mut socket, b'C', b"SELECT 0\0").await;
            send(&mut socket, b'Z', b"I").await;

            // 6. Preparation exposes a schema, but Bind/Execute denies access.
            let prepare = next_non_close_sync(&mut socket).await;
            assert!(prepare.iter().any(|(tag, _)| *tag == b'P'));
            send(&mut socket, b'1', b"").await;
            send(&mut socket, b't', &[0, 0]).await;
            send(&mut socket, b'T', &desc).await;
            send(&mut socket, b'Z', b"I").await;
            let run = next_non_close_sync(&mut socket).await;
            assert!(run.iter().any(|(tag, _)| *tag == b'B'));
            send(&mut socket, b'E', b"SERROR\0C42501\0Mdenied\0\0").await;
            send(&mut socket, b'Z', b"I").await;
        });

        let (client, connection) = Config::new().host("127.0.0.1").port(port)
            .user("guest").disable_tls().connect(NoTls).await.unwrap();
        let driver = tokio::spawn(connection);
        let mut cursor = client.cursor();

        // 1. SELECT populates rowcount and description
        cursor.execute("SELECT note FROM public_records", &[]).await.unwrap();
        assert_eq!(cursor.rowcount(), 1);
        assert_eq!(cursor.description().unwrap().len(), 1);
        assert_eq!(cursor.description().unwrap()[0].name, "note");

        // 2. execute_dml clears prior rows & description, sets rowcount to 2
        assert_eq!(cursor.execute_dml("INSERT INTO items VALUES ($1)", &[&10i32]).await.unwrap(), 2);
        assert_eq!(cursor.rowcount(), 2);
        assert!(cursor.description().is_none());
        assert!(cursor.fetchall().unwrap().is_empty());

        // 3. executemany accumulates affected rows
        assert_eq!(
            cursor.executemany("UPDATE items SET val = $1", &[&[&1i32], &[&2i32]]).await.unwrap(),
            4
        );
        assert_eq!(cursor.rowcount(), 4);
        assert!(cursor.description().is_none());

        // 4. executemany error resets rowcount to -1
        let err = cursor.executemany("UPDATE items SET val = $1", &[&[&3i32], &[&4i32]]).await.unwrap_err();
        assert_eq!(SqlState::from_io(&err).unwrap().code(), "42501");
        assert_eq!(cursor.rowcount(), -1);
        assert!(cursor.description().is_none());

        // 5. 0-row SELECT retains the authenticated prepared statement's schema.
        cursor.execute("SELECT note FROM empty_table", &[]).await.unwrap();
        assert_eq!(cursor.rowcount(), 0);
        assert_eq!(
            cursor.description(),
            Some(
                [ColumnDescription {
                    name: "note".to_string(),
                    type_name: "text".to_string(),
                    type_oid: 25,
                }]
                .as_slice()
            )
        );
        assert!(cursor.fetchall().unwrap().is_empty());

        // 6. Query denial must not publish prepared metadata or stale rows.
        let err = cursor.execute("SELECT note FROM denied_table", &[]).await.unwrap_err();
        assert_eq!(SqlState::from_io(&err).unwrap().code(), "42501");
        assert_eq!(cursor.rowcount(), -1);
        assert!(cursor.description().is_none());
        assert!(cursor.fetchall().unwrap().is_empty());

        drop(cursor);
        drop(client);
        server.await.unwrap();
        let _ = driver.await;
    }).await.unwrap();
}
