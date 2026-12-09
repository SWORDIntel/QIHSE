//! QIHSE Rust SDK: authenticated protocol adapters and local metrics/tracing.
//!
//! SQL calls authenticate through the configured username/password during
//! connection startup; `PgCursor` buffers results and metadata over that same
//! SQL path. `MongoClient::connect_auth` / `MongoConfig` provide an
//! authenticated, loopback-gated MongoDB `OP_MSG` client (unauthenticated
//! `MongoClient::connect` remains fail-closed). Opt-in `admin` provides a
//! pinned, authenticated QKP RESP2 session. HTTP and CDC remote operations
//! remain unavailable and fail closed; ClickHouse, Elasticsearch, Neo4j and
//! task-queue adapters are not implemented. Local metrics/tracing and UWP frame
//! types do not provide those transports.

pub mod error;
pub mod client;
pub mod pg_cursor;
pub mod query;
pub mod types;
pub mod mongo;
pub mod http;
pub mod cdc;
pub mod metrics;
#[cfg(feature = "qkp-admin-auth-preview")]
pub mod admin;

pub use client::{Client, Config, Connection, Transaction, NoTls};
pub use pg_cursor::{ColumnDescription, PgCursor};
pub use query::{Row, RowIter, SimpleQueryRow, SimpleQueryMessage};
pub use types::Type;
pub use tokio_postgres::error::Error;

// UWP wire protocol types (audited)
pub use error::{UwpError, UwpHeader, UwpFrame, AuthState, parse_response,
                UWP_MAGIC, UWP_VERSION, UWP_HEADER_SIZE, UWP_MAX_PAYLOAD,
                AUTH_CMD, target};

// MongoDB wire protocol
pub use mongo::{Client as MongoClient, MongoConfig, Database as MongoDatabase,
                Collection as MongoCollection, Document as MongoDocument, BsonValue,
                Cursor as MongoCursor, MongoError, InsertOneResult,
                InsertManyResult, UpdateResult, DeleteResult};

// HTTP/REST
pub use http::{HttpClient, Response as HttpResponse, Method as HttpMethod, HttpError};

// CDC
pub use cdc::{CdcClient, CdcEvent, CdcOp, CdcCallback};

// Metrics & Tracing
pub use metrics::{Counter, Gauge, Histogram, CollectorRegistry, Span, Tracer};
