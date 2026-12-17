//! In-process RESP mock node for hermetic browser tests (no engine, no keys,
//! no data dir). A handler closure maps each decoded command to a raw RESP
//! reply; every command seen is logged for assertions.
//!
//! Shared by `tests/python_browser*.rs` and `src/bin/qihse_browser_negative.rs`
//! via `#[path]`, the same pattern the C tests use for modules compiled
//! alongside their tests. Not every consumer uses every helper.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

pub type Command = Vec<Vec<u8>>;

pub struct MockNode {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Command>>>,
}

pub type Handler =
    dyn Fn(&[Vec<u8>], &mut Option<String>) -> Option<String> + Send + Sync + 'static;

impl MockNode {
    /// `None` from the handler closes the connection (peer-closed semantics).
    /// The `&mut Option<String>` slot is per-connection scratch (the handler
    /// stores the authenticated user there, like a real session).
    pub fn start(
        handler: impl Fn(&[Vec<u8>], &mut Option<String>) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(move |_| Box::new(handler) as Box<Handler>)
    }

    /// Like [`MockNode::start`], but the builder receives the bound port so
    /// replies can advertise the node's real `host:port`.
    pub fn start_with(builder: impl FnOnce(u16) -> Box<Handler>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("loopback listener");
        let port = listener.local_addr().expect("bound").port();
        let handler: Arc<Handler> = Arc::from(builder(port));
        let seen: Arc<Mutex<Vec<Command>>> = Arc::default();
        let log = seen.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let handler = handler.clone();
                let log = log.clone();
                thread::spawn(move || serve(stream, handler, log));
            }
        });
        Self { port, seen }
    }

    /// Commands seen so far, decoded as text.
    pub fn commands(&self) -> Vec<Vec<String>> {
        self.seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|args| {
                args.iter()
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect()
            })
            .collect()
    }

    pub fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

fn serve(mut stream: TcpStream, handler: Arc<Handler>, log: Arc<Mutex<Vec<Command>>>) {
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    let mut session: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let Some(count) = line
            .trim()
            .strip_prefix('*')
            .and_then(|n| n.parse::<usize>().ok())
        else {
            return;
        };
        let mut args: Vec<Vec<u8>> = Vec::with_capacity(count);
        for _ in 0..count {
            let mut header = String::new();
            if reader.read_line(&mut header).unwrap_or(0) == 0 {
                return;
            }
            let Some(len) = header
                .trim()
                .strip_prefix('$')
                .and_then(|n| n.parse::<usize>().ok())
            else {
                return;
            };
            let mut buffer = vec![0u8; len + 2];
            if reader.read_exact(&mut buffer).is_err() {
                return;
            }
            buffer.truncate(len);
            args.push(buffer);
        }
        log.lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(args.clone());
        let reply = handler(&args, &mut session);
        let Some(reply) = reply else { return };
        if stream.write_all(reply.as_bytes()).is_err() {
            return;
        }
    }
}

pub fn text(args: &[Vec<u8>], index: usize) -> String {
    args.get(index)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .unwrap_or_default()
}

pub fn simple(value: &str) -> String {
    format!("+{value}\r\n")
}

pub fn error(class: &str, message: impl AsRef<str>) -> String {
    let message = message.as_ref();
    if message.is_empty() {
        format!("-{class}\r\n")
    } else {
        format!("-{class} {message}\r\n")
    }
}

pub fn int(value: i64) -> String {
    format!(":{value}\r\n")
}

/// Bulk string (byte-exact; the payload may contain CRLF).
pub fn bulk(value: impl AsRef<[u8]>) -> String {
    let value = value.as_ref();
    // Build as bytes so binary payloads survive the String reply type.
    let mut out = format!("${}\r\n", value.len()).into_bytes();
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
    String::from_utf8(out).expect("reply is valid UTF-8")
}

pub fn array(items: &[String]) -> String {
    let mut out = format!("*{}\r\n", items.len());
    for item in items {
        out.push_str(item);
    }
    out
}

/// Reply queue: each command pops the next raw reply; when empty the
/// connection is closed.
pub struct Replies {
    queue: Arc<Mutex<VecDeque<String>>>,
}

impl Replies {
    pub fn new(replies: Vec<String>) -> Self {
        Self {
            queue: Arc::new(Mutex::new(replies.into())),
        }
    }

    pub fn handler(
        &self,
    ) -> impl Fn(&[Vec<u8>], &mut Option<String>) -> Option<String> + Send + Sync + 'static {
        let queue = self.queue.clone();
        move |_, _| queue.lock().unwrap_or_else(|p| p.into_inner()).pop_front()
    }
}
