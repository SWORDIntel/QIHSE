//! Tiny HTTP/1.1 client for browser tests and runners: one request per
//! connection, JSON bodies, cookie + CSRF bookkeeping, bounded reads.
//!
//! Shared via `#[path]` with `src/bin/qihse_browser_negative.rs`. Not every
//! consumer uses every helper.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

#[derive(Default)]
pub struct Http {
    pub base: String,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub origin: bool,
}

impl Http {
    pub fn new(port: u16) -> Self {
        Self {
            base: format!("http://127.0.0.1:{port}"),
            cookie: None,
            csrf: None,
            origin: false,
        }
    }

    pub fn get(&self, path: &str) -> Reply {
        self.request("GET", path, None, true)
    }

    pub fn post(&self, path: &str, body: Value) -> Reply {
        self.request("POST", path, Some(body), true)
    }

    pub fn post_no_csrf(&self, path: &str, body: Value) -> Reply {
        self.request("POST", path, Some(body), false)
    }

    pub fn request(&self, method: &str, path: &str, body: Option<Value>, send_csrf: bool) -> Reply {
        let authority = self.base.trim_start_matches("http://");
        let (host, port) = authority.rsplit_once(':').expect("host:port");
        let port: u16 = port.parse().expect("port");
        let mut stream = TcpStream::connect((host, port)).expect("bridge reachable");
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .expect("timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(120)))
            .expect("timeout");
        let payload = body
            .as_ref()
            .map(|b| b.to_string().into_bytes())
            .unwrap_or_default();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if self.origin {
            request.push_str(&format!("Origin: {}\r\n", self.base));
        }
        if let Some(cookie) = &self.cookie {
            request.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        if send_csrf {
            if let Some(csrf) = &self.csrf {
                request.push_str(&format!("X-QIHSE-CSRF: {csrf}\r\n"));
            }
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).expect("write request");
        stream.write_all(&payload).expect("write body");
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        parse_reply(&raw)
    }

    /// Apply `Set-Cookie` and the login CSRF token from a reply.
    pub fn adopt(&mut self, reply: &Reply) {
        for (name, value) in &reply.headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                if let Some((cookie, _)) = value.split_once(';') {
                    self.cookie = Some(cookie.trim().to_owned());
                }
            }
        }
        if let Some(csrf) = reply.body.get("csrf").and_then(Value::as_str) {
            self.csrf = Some(csrf.to_owned());
        }
    }
}

fn parse_reply(raw: &[u8]) -> Reply {
    let text = String::from_utf8_lossy(raw).into_owned();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Reply {
            status: 0,
            body: Value::Null,
            headers: Vec::new(),
        };
    };
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let body = if body.trim_start().starts_with('{') || body.trim_start().starts_with('[') {
        serde_json::from_str(body).unwrap_or(Value::Null)
    } else {
        Value::String(body.to_owned())
    };
    Reply {
        status,
        body,
        headers,
    }
}

/// Assertion helper: prints `[PASS] name` or exits with `[FAIL]`.
pub struct Checks {
    pub passed: usize,
}

impl Checks {
    pub fn new() -> Self {
        Self { passed: 0 }
    }

    pub fn ok(&mut self, name: &str, condition: bool, detail: impl std::fmt::Display) {
        if !condition {
            eprintln!("[FAIL] {name} {detail}");
            std::process::exit(1);
        }
        self.passed += 1;
        println!("[PASS] {name}");
    }
}

impl Default for Checks {
    fn default() -> Self {
        Self::new()
    }
}
