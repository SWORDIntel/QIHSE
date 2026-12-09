//! HTTP/REST client for QIHSE HTTP API

use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}

impl std::error::Error for HttpError {}

/// HTTP response
pub struct Response {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn ok(&self) -> bool {
        self.status < 400
    }

    pub fn raise_for_status(&self) -> Result<(), HttpError> {
        if self.status >= 400 {
            Err(HttpError { status: self.status, message: self.text() })
        } else {
            Ok(())
        }
    }
}

/// HTTP method
#[derive(Debug, Clone, Copy)]
pub enum Method {
    Get, Post, Put, Delete, Patch,
}

/// HTTP client; network access is unavailable until authenticated authorization is implemented.
pub struct HttpClient;

impl HttpClient {
    pub fn new(_host: &str, _port: u16) -> Self {
        HttpClient
    }

    pub fn timeout(self, _dur: Duration) -> Self {
        self
    }

    pub fn request(&self, _method: Method, _path: &str, _body: Option<&[u8]>) -> Result<Response, HttpError> {
        Err(HttpError {
            status: 0,
            message: "HTTP client unavailable: authenticated authorization is not implemented".into(),
        })
    }

    pub fn get(&self, path: &str) -> Result<Response, HttpError> {
        self.request(Method::Get, path, None)
    }

    pub fn post(&self, path: &str, body: &[u8]) -> Result<Response, HttpError> {
        self.request(Method::Post, path, Some(body))
    }

    pub fn put(&self, path: &str, body: &[u8]) -> Result<Response, HttpError> {
        self.request(Method::Put, path, Some(body))
    }

    pub fn delete(&self, path: &str) -> Result<Response, HttpError> {
        self.request(Method::Delete, path, None)
    }
}
