//! Minimal, bounded HTTP/1.1 server for the loopback bridge — the Rust
//! counterpart of Python's `ThreadingHTTPServer` handler plumbing.
//!
//! GET/POST only, `Content-Length` bodies, keep-alive, and strict limits: a
//! request whose body cannot be consumed closes the connection so the next
//! request can never be parsed from leftover bytes.

use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_LINE_BYTES: usize = 8 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const MAX_BODY_BYTES: usize = 1 << 20;
const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REQUESTS_PER_CONNECTION: usize = 1000;
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a keep-alive connection may idle between requests before the
/// server closes it (browsers reopen transparently); keeps idle sockets from
/// pinning a bounded handler slot.
pub const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(5);
/// How long the accept loop queues a connection for a handler slot before
/// answering 503; longer than `KEEP_ALIVE_IDLE` so an idle slot frees first.
pub const ACCEPT_WAIT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub struct Request {
    pub method: String,
    /// Percent-decoded path (no query).
    pub path: String,
    /// First value per key, empty values dropped (`parse_qs` semantics).
    pub query: BTreeMap<String, String>,
    /// Original query string, before legacy lossy decoding drops duplicates and empty values.
    pub raw_query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
}

struct CappedJson(Vec<u8>);

impl Write for CappedJson {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_JSON_BODY_BYTES - self.0.len() {
            return Err(io::Error::other("JSON response exceeds 16 MiB"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Response {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        let mut body = CappedJson(Vec::new());
        let status = if serde_json::to_writer(&mut body, value).is_ok() {
            status
        } else {
            body.0 =
                br#"{"error_class":"RESPONSE_TOO_LARGE","message":"JSON response exceeds 16 MiB"}"#
                    .to_vec();
            503
        };
        Self {
            status,
            content_type: "application/json".into(),
            body: body.0,
            extra_headers: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: String) -> Self {
        self.extra_headers.push((name.to_owned(), value));
        self
    }

    pub fn reason(&self) -> &'static str {
        match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            413 => "Payload Too Large",
            431 => "Request Header Fields Too Large",
            501 => "Not Implemented",
            503 => "Service Unavailable",
            505 => "HTTP Version Not Supported",
            _ => "",
        }
    }
}

#[derive(Debug)]
pub struct ReadError {
    pub status: u16,
    pub error_class: &'static str,
    pub message: String,
}

impl ReadError {
    /// Every read error closes the connection: an unconsumed body or a
    /// truncated header block must never be parsed as the next request.
    fn new(status: u16, error_class: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            error_class,
            message: message.into(),
        }
    }

    pub fn response(&self) -> Response {
        Response::json(
            self.status,
            &serde_json::json!({"error_class": self.error_class, "message": self.message}),
        )
    }
}

/// Percent-decoding with `+` → space when `plus_as_space` (query strings).
/// Malformed escapes are left verbatim, like `urllib.parse.unquote`.
fn percent_decode(text: &str, plus_as_space: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'+' && plus_as_space {
            out.push(b' ');
            index += 1;
        } else if byte == b'%' && index + 2 < bytes.len() {
            // Two more bytes exist at index + 1 and index + 2.
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("%");
            match u8::from_str_radix(hex, 16) {
                Ok(decoded) => {
                    out.push(decoded);
                    index += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    index += 1;
                }
            }
        } else {
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if value.is_empty() {
            continue;
        }
        out.entry(percent_decode(key, true))
            .or_insert_with(|| percent_decode(value, true));
    }
    out
}

/// Read one line (through `\n`) under the per-line cap. `None` = clean end
/// of input, including an idle keep-alive timeout before any byte arrived.
fn read_limited_line(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
    idle: Duration,
) -> Result<Option<String>, ReadError> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReadError::new(
                408,
                "BAD_REQUEST",
                "request deadline exceeded",
            ));
        }
        let _ = reader.get_ref().set_read_timeout(Some(remaining.min(idle)));
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if line.len() > MAX_LINE_BYTES {
                    return Err(ReadError::new(431, "BAD_REQUEST", "header line too long"));
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return if line.is_empty() {
                    Ok(None)
                } else {
                    Err(ReadError::new(408, "BAD_REQUEST", "incomplete header line"))
                }
            }
            Err(_) => return Err(ReadError::new(400, "BAD_REQUEST", "read failed")),
        }
    }
    if line.is_empty() {
        return Ok(None);
    }
    if !line.ends_with(b"\n") {
        return Err(ReadError::new(400, "BAD_REQUEST", "incomplete header line"));
    }
    Ok(Some(
        String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_owned(),
    ))
}

/// Read one request. `None` means a clean end of input (idle keep-alive
/// timeout or peer close) — just close the connection.
pub fn read_request(
    reader: &mut BufReader<TcpStream>,
    stream: &mut TcpStream,
) -> Result<Option<Request>, ReadError> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let idle = reader
        .get_ref()
        .read_timeout()
        .ok()
        .flatten()
        .unwrap_or(IO_TIMEOUT);
    let Some(request_line) = read_limited_line(reader, deadline, idle)? else {
        return Ok(None);
    };
    if request_line.is_empty() {
        // Tolerate a stray CRLF between pipelined requests.
        let Some(request_line) = read_limited_line(reader, deadline, idle)? else {
            return Ok(None);
        };
        return parse_from(request_line, reader, stream, deadline);
    }
    parse_from(request_line, reader, stream, deadline)
}

fn parse_from(
    request_line: String,
    reader: &mut BufReader<TcpStream>,
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<Option<Request>, ReadError> {
    // Bytes are arriving: the header/body phase gets the full I/O timeout,
    // whatever the idle keep-alive limit was.
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let bad = |message: &str| ReadError::new(400, "BAD_REQUEST", message);
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let version = parts.next().unwrap_or("").to_owned();
    if method.is_empty()
        || target.is_empty()
        || !method.bytes().all(|b| b.is_ascii_alphabetic())
        || (version != "HTTP/1.0" && version != "HTTP/1.1")
    {
        return Err(ReadError::new(
            505,
            "BAD_REQUEST",
            "only HTTP/1.0 and HTTP/1.1 are supported",
        ));
    }
    if parts.next().is_some() {
        return Err(bad("malformed request line"));
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = request_line.len();
    loop {
        let Some(line) = read_limited_line(reader, deadline, IO_TIMEOUT)? else {
            return Err(bad("truncated headers"));
        };
        if line.is_empty() {
            break;
        }
        header_bytes += line.len();
        if header_bytes > MAX_HEADER_BYTES || headers.len() >= MAX_HEADERS {
            return Err(ReadError::new(431, "BAD_REQUEST", "headers too large"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("malformed header"));
        };
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }

    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target.as_str(), ""),
    };
    let request_header = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    // Reject ambiguous framing instead of choosing one of several lengths.
    if [
        "Content-Length",
        "Transfer-Encoding",
        "Host",
        "Origin",
        "Cookie",
        "X-QIHSE-CSRF",
    ]
    .iter()
    .any(|name| {
        headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .count()
            > 1
    }) {
        return Err(bad("ambiguous body framing"));
    }
    let connection = request_header("Connection")
        .unwrap_or("")
        .to_ascii_lowercase();
    let keep_alive = if version == "HTTP/1.0" {
        connection
            .split(',')
            .any(|token| token.trim() == "keep-alive")
    } else {
        !connection.split(',').any(|token| token.trim() == "close")
    };

    if request_header("Transfer-Encoding").is_some() {
        return Err(ReadError::new(
            501,
            "BAD_REQUEST",
            "transfer-encoded bodies are not supported",
        ));
    }
    let mut body = Vec::new();
    if let Some(length) = request_header("Content-Length") {
        let Ok(length) = length.trim().parse::<usize>() else {
            return Err(ReadError::new(400, "BAD_REQUEST", "invalid Content-Length"));
        };
        if length > MAX_BODY_BYTES {
            return Err(ReadError::new(
                413,
                "PAYLOAD_TOO_LARGE",
                "body exceeds 1 MiB",
            ));
        }
        if request_header("Expect").is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
        {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        body = vec![0u8; length];
        let mut offset = 0;
        while offset < length {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ReadError::new(
                    408,
                    "BAD_REQUEST",
                    "request deadline exceeded",
                ));
            }
            let _ = reader.get_ref().set_read_timeout(Some(remaining));
            match reader.read(&mut body[offset..]) {
                Ok(0) => return Err(bad("truncated body")),
                Ok(n) => offset += n,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(ReadError::new(
                        408,
                        "BAD_REQUEST",
                        "request deadline exceeded",
                    ));
                }
                Err(_) => return Err(bad("body read failed")),
            }
        }
    }

    let decoded_path = percent_decode(path, false);
    let mut parsed_query = parse_query(query);
    if decoded_path.starts_with("/api/v1/") {
        let nodes: Vec<_> = query
            .split('&')
            .filter_map(|part| {
                let (key, value) = part.split_once('=').unwrap_or((part, ""));
                (percent_decode(key, true) == "node").then_some(value)
            })
            .collect();
        if nodes.len() > 1 {
            return Err(bad("duplicate node selector"));
        }
        if nodes.first().is_some_and(|value| value.is_empty()) {
            parsed_query.insert("node".into(), String::new());
        }
    }
    Ok(Some(Request {
        method,
        path: decoded_path,
        query: parsed_query,
        raw_query: query.to_owned(),
        headers,
        body,
        keep_alive,
    }))
}

/// RFC 7231 `Date:` value (IMF-fixdate) for the current time.
fn http_date() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    http_date_from(i64::try_from(seconds).unwrap_or(0))
}

fn http_date_from(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let weekday = days.rem_euclid(7) as usize; // 1970-01-01 was a Thursday
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

pub fn write_response(
    stream: &mut TcpStream,
    response: &Response,
    keep_alive: bool,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nServer: qihse-browser/2.0 (rust)\r\nDate: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {}\r\n",
        response.status,
        response.reason(),
        http_date(),
        response.content_type,
        response.body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    for (name, value) in &response.extra_headers {
        // Header values come only from this bridge; refuse anything that
        // could split the header block.
        if name.bytes().all(|b| b.is_ascii_graphic()) && !value.contains(['\r', '\n', '\0']) {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_response_caps_serialization_without_partial_payload() {
        let exact = Response::json(
            200,
            &serde_json::Value::String("x".repeat(MAX_JSON_BODY_BYTES - 2)),
        );
        assert_eq!(exact.status, 200);
        assert_eq!(exact.body.len(), MAX_JSON_BODY_BYTES);
        let protected = format!("SENTINEL-{}", "\0".repeat(MAX_JSON_BODY_BYTES / 6 + 1));
        let denied = Response::json(200, &serde_json::Value::String(protected));
        assert_eq!(denied.status, 503);
        assert!(denied.body.len() < 256);
        assert!(!denied
            .body
            .windows(b"SENTINEL".len())
            .any(|w| w == b"SENTINEL"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&denied.body).unwrap()["error_class"],
            "RESPONSE_TOO_LARGE"
        );
    }

    #[test]
    fn query_parsing_matches_parse_qs_first_value_and_drops_empty() {
        let query = parse_query("pattern=pub%3A*&node=&node=1&x=a+b&flag&y=");
        assert_eq!(query.get("pattern").map(String::as_str), Some("pub:*"));
        assert_eq!(query.get("node").map(String::as_str), Some("1"));
        assert_eq!(query.get("x").map(String::as_str), Some("a b"));
        assert!(!query.contains_key("flag") && !query.contains_key("y"));
    }

    #[test]
    fn percent_decode_handles_escapes_and_leaves_malformed_verbatim() {
        assert_eq!(percent_decode("/a%20b/%2e%2e/c", false), "/a b/../c");
        assert_eq!(percent_decode("/a%zz", false), "/a%zz");
        assert_eq!(percent_decode("x%4", false), "x%4");
        assert_eq!(percent_decode("%41", false), "A");
        assert_eq!(percent_decode("a+b", false), "a+b");
    }

    #[test]
    fn rejects_ambiguous_framing_and_incomplete_lines() {
        use std::net::TcpListener;
        use std::thread;
        for (wire, status) in [
            ("POST /api/v1/keys HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 4\r\n\r\n", 400),
            ("POST /api/v1/keys HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 501),
            ("GET /api/v1/keys HTTP/1.1\r\nBroken", 400),
            ("GET /api/v1/key?node=0&node=1 HTTP/1.1\r\n\r\n", 400),
            ("GET /api/whoami HTTP/1.1 extra\r\n\r\n", 400),
            ("GET /api/whoami HTTP/1.1EVIL\r\n\r\n", 505),
            ("POST /api/logout HTTP/1.1\r\nCookie: qihse_browse=a\r\nCookie: qihse_browse=b\r\nContent-Length: 0\r\n\r\n", 400),
            ("POST /api/logout HTTP/1.1\r\nX-QIHSE-CSRF: a\r\nX-QIHSE-CSRF: b\r\nContent-Length: 0\r\n\r\n", 400),
        ] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let wire = wire.as_bytes().to_vec();
            let writer = thread::spawn(move || {
                let mut client = TcpStream::connect(addr).unwrap();
                client.write_all(&wire).unwrap();
            });
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            assert_eq!(read_request(&mut reader, &mut stream).unwrap_err().status, status);
            writer.join().unwrap();
        }
    }

    #[test]
    fn v1_keeps_explicitly_empty_node_selector_for_validation() {
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        client
            .write_all(b"GET /api/v1/key?name=pub%3Ax&node= HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let request = read_request(&mut reader, &mut stream).unwrap().unwrap();
        assert_eq!(request.query.get("node").map(String::as_str), Some(""));
        assert_eq!(request.query.get("name").map(String::as_str), Some("pub:x"));
    }

    #[test]
    fn v2_preserves_ambiguous_raw_query_without_changing_legacy_parse() {
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        client
            .write_all(b"GET /api/v2/keys?node=0&%6eode=1&count=&pattern=%ZZ HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let request = read_request(&mut reader, &mut stream).unwrap().unwrap();
        assert_eq!(request.raw_query, "node=0&%6eode=1&count=&pattern=%ZZ");
        assert_eq!(request.query.get("node").map(String::as_str), Some("0"));
        assert!(!request.query.contains_key("count"));
        assert!(super::super::v2::KeysQuery::parse(&request.raw_query, 2).is_err());
    }

    #[test]
    fn partial_request_has_a_wall_clock_deadline() {
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        client.write_all(b"GET /api/v1/").unwrap();
        let mut reader = BufReader::new(stream);
        let deadline = Instant::now() + Duration::from_millis(30);
        let error = read_limited_line(&mut reader, deadline, IO_TIMEOUT).unwrap_err();
        assert_eq!(error.status, 408);
    }

    #[test]
    fn http_date_is_imf_fixdate() {
        // The RFC 7231 example instant.
        assert_eq!(http_date_from(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date_from(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date().len(), 29);
    }
}
