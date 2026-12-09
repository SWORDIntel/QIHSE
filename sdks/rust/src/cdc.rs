//! CDC (Change Data Capture) client for QIHSE

use std::io::{self, ErrorKind};
use std::sync::Arc;
use std::sync::Mutex;

/// CDC event operation type
#[derive(Debug, Clone)]
pub enum CdcOp {
    Insert, Update, Delete,
}

impl CdcOp {
    pub fn as_str(&self) -> &str {
        match self {
            CdcOp::Insert => "insert", CdcOp::Update => "update", CdcOp::Delete => "delete",
        }
    }
}

/// A single CDC event
#[derive(Debug, Clone)]
pub struct CdcEvent {
    pub op: CdcOp,
    pub table: String,
    pub key: Vec<u8>,
    pub old_value: Option<Vec<u8>>,
    pub new_value: Option<Vec<u8>>,
    pub lsn: u64,
    pub timestamp: u64,
}

/// CDC subscription callback type
pub type CdcCallback = Arc<dyn Fn(CdcEvent) + Send + Sync>;

/// CDC client
pub struct CdcClient {
    subscriptions: Mutex<Vec<(String, CdcCallback)>>,
}

impl CdcClient {
    pub fn new(_host: &str, _port: u16) -> Self {
        CdcClient { subscriptions: Mutex::new(Vec::new()) }
    }

    pub fn subscribe<F>(&self, name: &str, callback: F)
    where F: Fn(CdcEvent) + Send + Sync + 'static
    {
        self.subscriptions.lock().unwrap().push((name.to_string(), Arc::new(callback)));
    }

    pub fn unsubscribe(&self, name: &str) {
        let mut subs = self.subscriptions.lock().unwrap();
        subs.retain(|(n, _)| n != name);
    }

    /// CDC transport is unavailable; no connection or callback is started.
    pub fn start_blocking(&self) -> io::Result<()> {
        Err(io::Error::new(ErrorKind::Unsupported, "CDC transport is unavailable"))
    }

    pub fn stop(&self) {}

    /// No server LSN can be reported without an authenticated CDC transport.
    pub fn get_lsn(&self) -> io::Result<u64> {
        Err(io::Error::new(ErrorKind::Unsupported, "CDC LSN is unavailable"))
    }
}
