//! PostgreSQL wire client and small async API compatible with the SDK surface.

use crate::error::{target, AuthState, UwpError};
use crate::query::{Row, SimpleQueryMessage, SimpleQueryRow};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_postgres::config::SslMode;
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::types::ToSql;

/// Explicit plaintext connector; requires [`Config::disable_tls`].
pub use tokio_postgres::NoTls;

/// SQLSTATE from a PostgreSQL server error. Transport and local client errors
/// have no SQLSTATE and return `None` from [`SqlState::from_io`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlState(String);

/// Meaning of a database SQLSTATE for transaction-aware callers. Only a
/// serialization conflict is a candidate for replay of the whole logical
/// transaction; an ambiguous outcome requires a durable retry lookup first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlErrorKind {
    PermissionDenied,
    SerializationConflict,
    AmbiguousOutcome,
    TransactionAborted,
    Other,
}

impl SqlState {
    pub fn from_io(error: &io::Error) -> Option<Self> {
        let pg = error.get_ref()?.downcast_ref::<tokio_postgres::Error>()?;
        Some(Self(pg.as_db_error()?.code().code().to_owned()))
    }

    pub fn code(&self) -> &str {
        &self.0
    }

    /// Classify a server error while retaining the exact SQLSTATE in `code`.
    pub fn kind(&self) -> SqlErrorKind {
        match self.0.as_str() {
            "42501" => SqlErrorKind::PermissionDenied,
            "40001" | "40P01" => SqlErrorKind::SerializationConflict,
            "40003" => SqlErrorKind::AmbiguousOutcome,
            "25P02" => SqlErrorKind::TransactionAborted,
            _ => SqlErrorKind::Other,
        }
    }
}

/// Outcome of sending COMMIT. `ServerResponded` means the server accepted the
/// command; tokio-postgres does not expose its command tag, so callers must not
/// use this alone as proof that an already-aborted transaction committed.
#[derive(Debug)]
pub enum CommitOutcome {
    ServerResponded,
    Rejected { state: SqlState, error: io::Error },
    NotSent(io::Error),
    /// Transport failed after send, or the server reported SQLSTATE 40003.
    /// The original SQLSTATE remains available through `SqlState::from_io`.
    Indeterminate(io::Error),
}

/// Connection configuration builder.
pub struct Config {
    host: String,
    port: u16,
    dbname: String,
    user: String,
    password: String,
    ssl_mode: SslMode,
}

impl Config {
    pub fn new() -> Self {
        Self {
            host: "localhost".into(),
            port: 5432,
            dbname: "test".into(),
            user: "admin".into(),
            password: String::new(),
            ssl_mode: SslMode::Require,
        }
    }
    pub fn host(mut self, host: &str) -> Self {
        self.host = host.to_string();
        self
    }
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }
    pub fn dbname(mut self, dbname: &str) -> Self {
        self.dbname = dbname.to_string();
        self
    }
    pub fn user(mut self, user: &str) -> Self {
        self.user = user.to_string();
        self
    }
    pub fn password(mut self, password: &str) -> Self {
        self.password = password.to_string();
        self
    }

    /// Explicitly opt into plaintext transport, for use with [`NoTls`].
    /// Credentials and SQL traffic will not be encrypted.
    pub fn disable_tls(mut self) -> Self {
        self.ssl_mode = SslMode::Disable;
        self
    }

    /// Connect and authenticate using the configured database principal.
    ///
    /// Authentication completes during the PostgreSQL startup handshake. A
    /// returned client is considered authenticated only after that succeeds.
    /// TLS is required unless explicitly disabled. The supplied connector is
    /// responsible for verifying the configured host and its certificate chain;
    /// TLS errors never trigger a plaintext retry.
    pub async fn connect<T>(&self, tls: T) -> io::Result<(Client, Connection)>
    where
        T: MakeTlsConnect<tokio_postgres::Socket> + Send,
        T::Stream: Send + 'static,
    {
        let mut pg = tokio_postgres::Config::new();
        pg.host(&self.host)
            .port(self.port)
            .dbname(&self.dbname)
            .user(&self.user)
            .password(&self.password)
            .ssl_mode(self.ssl_mode);
        let (client, connection) = pg.connect(tls).await.map_err(pg_error)?;
        let task: Pin<Box<dyn Future<Output = io::Result<()>> + Send>> =
            Box::pin(async move { connection.await.map_err(pg_error) });
        let inner = Arc::new(Mutex::new(ClientInner {
            client: Some(Arc::new(client)),
            closed: false,
            auth_state: AuthState::Authenticated,
        }));
        Ok((Client { inner, abandoned: Arc::new(AtomicBool::new(false)) }, Connection { task }))
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// Database client. Calls are serialized on the underlying connection.
pub struct Client {
    inner: Arc<Mutex<ClientInner>>,
    abandoned: Arc<AtomicBool>,
}

struct ClientInner {
    client: Option<Arc<tokio_postgres::Client>>,
    closed: bool,
    auth_state: AuthState,
}

impl Client {
    /// Create a buffered cursor over this client's authenticated PostgreSQL query path.
    pub fn cursor(&self) -> crate::pg_cursor::PgCursor<'_> {
        crate::pg_cursor::PgCursor::new(self)
    }

    /// Create a disconnected client. Use [`Config::connect`] for a usable one.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ClientInner {
                client: None,
                closed: false,
                auth_state: AuthState::Unauthenticated,
            })),
            abandoned: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Authentication is performed at connect time with the configured user.
    /// This method refuses to turn a disconnected client into an authenticated
    /// one without a server handshake.
    pub async fn authenticate(&self, _username: &str, _password: &str) -> Result<(), UwpError> {
        let inner = self.inner.lock().await;
        if !self.abandoned.load(Ordering::Acquire)
            && inner.client.is_some() && inner.auth_state == AuthState::Authenticated {
            Ok(())
        } else {
            Err(UwpError::Auth(
                "connect with Config credentials before issuing SQL".into(),
            ))
        }
    }

    pub async fn is_authenticated(&self) -> bool {
        let inner = self.inner.lock().await;
        !self.abandoned.load(Ordering::Acquire)
            && inner.auth_state == AuthState::Authenticated
    }

    async fn pg_client(&self) -> io::Result<Arc<tokio_postgres::Client>> {
        let inner = self.inner.lock().await;
        if self.abandoned.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "transaction was abandoned"));
        }
        inner
            .auth_state
            .check(target::SQL)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        if inner.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "client is closed",
            ));
        }
        inner
            .client
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "client is not connected"))
    }

    pub async fn simple_query(&self, query: &str) -> io::Result<Vec<SimpleQueryMessage>> {
        self.pg_client()
            .await?
            .simple_query(query)
            .await
            .map(|messages| {
                messages
                    .into_iter()
                    .filter_map(|m| match m {
                        tokio_postgres::SimpleQueryMessage::Row(row) => Some({
                            let values = (0..row.len())
                                .map(|i| row.get(i).map(str::to_owned))
                                .collect();
                            SimpleQueryMessage::Row(SimpleQueryRow::new(values))
                        }),
                        tokio_postgres::SimpleQueryMessage::CommandComplete(n) => {
                            Some(SimpleQueryMessage::CommandComplete(n))
                        }
                        tokio_postgres::SimpleQueryMessage::RowDescription(_) => None,
                        _ => None,
                    })
                    .collect()
            })
            .map_err(pg_error)
    }

    pub async fn query(&self, query: &str, params: &[&(dyn ToSql + Sync)]) -> io::Result<Vec<Row>> {
        self.pg_client()
            .await?
            .query(query, params)
            .await
            .map_err(pg_error)
    }

    pub(crate) async fn query_prepared(
        &self, statement: &Statement, params: &[&(dyn ToSql + Sync)],
    ) -> io::Result<Vec<Row>> {
        self.pg_client()
            .await?
            .query(&statement.inner, params)
            .await
            .map_err(pg_error)
    }

    pub async fn execute(&self, query: &str, params: &[&(dyn ToSql + Sync)]) -> io::Result<u64> {
        self.pg_client()
            .await?
            .execute(query, params)
            .await
            .map_err(pg_error)
    }

    pub async fn batch_execute(&self, query: &str) -> io::Result<()> {
        self.pg_client()
            .await?
            .batch_execute(query)
            .await
            .map_err(pg_error)
    }

    pub async fn transaction(&self) -> io::Result<Transaction> {
        self.batch_execute("BEGIN").await?;
        Ok(Transaction {
            inner: self.inner.clone(),
            abandoned: self.abandoned.clone(),
            done: false,
        })
    }

    pub async fn prepare(&self, query: &str) -> io::Result<Statement> {
        let pg_statement = self
            .pg_client()
            .await?
            .prepare(query)
            .await
            .map_err(pg_error)?;
        Ok(Statement {
            inner: pg_statement,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.abandoned.load(Ordering::Acquire)
            || self.inner.try_lock().map(|g| g.closed).unwrap_or(false)
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// Prepared PostgreSQL statement.
pub struct Statement {
    inner: tokio_postgres::Statement,
}
impl Statement {
    pub fn params(&self) -> &[tokio_postgres::types::Type] {
        self.inner.params()
    }
    pub fn columns(&self) -> &[tokio_postgres::Column] {
        self.inner.columns()
    }
}

/// Transaction handle. Dropping an unfinished handle closes the client so a
/// pooled connection cannot accidentally be reused with an open transaction.
pub struct Transaction {
    inner: Arc<Mutex<ClientInner>>,
    abandoned: Arc<AtomicBool>,
    done: bool,
}
impl Transaction {
    async fn client(&self) -> io::Result<Arc<tokio_postgres::Client>> {
        let inner = self.inner.lock().await;
        if self.abandoned.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "transaction was abandoned"));
        }
        inner
            .auth_state
            .check(target::SQL)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        if inner.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "client is closed",
            ));
        }
        inner
            .client
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "client is not connected"))
    }
    pub async fn execute(&self, query: &str, params: &[&(dyn ToSql + Sync)]) -> io::Result<u64> {
        let client = self.client().await?;
        client.execute(query, params).await.map_err(pg_error)
    }
    pub async fn query(&self, query: &str, params: &[&(dyn ToSql + Sync)]) -> io::Result<Vec<Row>> {
        let client = self.client().await?;
        client.query(query, params).await.map_err(pg_error)
    }
    pub async fn commit(mut self) -> io::Result<()> {
        self.client()
            .await?
            .batch_execute("COMMIT")
            .await
            .map_err(pg_error)?;
        self.done = true;
        Ok(())
    }
    /// Classify server rejection separately from local refusal and transport
    /// uncertainty. On any failure the handle is closed by `Drop`, so a pooled
    /// client cannot continue with an unresolved transaction.
    pub async fn commit_outcome(mut self) -> CommitOutcome {
        let client = match self.client().await {
            Ok(client) => client,
            Err(error) => return CommitOutcome::NotSent(error),
        };
        match client.batch_execute("COMMIT").await {
            Ok(()) => {
                self.done = true;
                CommitOutcome::ServerResponded
            }
            Err(error) => {
                let error = pg_error(error);
                match SqlState::from_io(&error) {
                    Some(state) if state.kind() == SqlErrorKind::AmbiguousOutcome =>
                        CommitOutcome::Indeterminate(error),
                    Some(state) => CommitOutcome::Rejected { state, error },
                    None => CommitOutcome::Indeterminate(error),
                }
            }
        }
    }
    pub async fn rollback(mut self) -> io::Result<()> {
        self.client()
            .await?
            .batch_execute("ROLLBACK")
            .await
            .map_err(pg_error)?;
        self.done = true;
        Ok(())
    }
}
impl Drop for Transaction {
    fn drop(&mut self) {
        if !self.done {
            self.abandoned.store(true, Ordering::Release);
            if let Ok(mut inner) = self.inner.try_lock() {
                inner.closed = true;
                inner.client.take();
            }
        }
    }
}

/// Future that drives socket input and PostgreSQL responses.
pub struct Connection {
    task: Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
}
impl Future for Connection {
    type Output = io::Result<()>;
    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.task.as_mut().poll(cx)
    }
}

fn pg_error(e: tokio_postgres::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disconnected_client_cannot_query_or_self_authenticate() {
        let client = Client::new();
        let err = client.query("SELECT 1", &[]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(client.authenticate("operator", "password").await.is_err());
        assert!(!client.is_authenticated().await);
    }

    #[test]
    fn config_has_postgres_defaults() {
        let config = Config::default();
        assert_eq!(config.host, "localhost");
        assert_eq!(config.port, 5432);
        assert_eq!(config.dbname, "test");
        assert_eq!(config.ssl_mode, SslMode::Require);
        assert_eq!(config.disable_tls().ssl_mode, SslMode::Disable);
    }

    #[tokio::test]
    async fn commit_without_connection_is_not_sent() {
        let transaction = Transaction {
            inner: Arc::new(Mutex::new(ClientInner {
                client: None,
                closed: false,
                auth_state: AuthState::Authenticated,
            })),
            abandoned: Arc::new(AtomicBool::new(false)),
            done: false,
        };
        match transaction.commit_outcome().await {
            CommitOutcome::NotSent(error) => assert_eq!(error.kind(), io::ErrorKind::NotConnected),
            other => panic!("unexpected commit outcome: {other:?}"),
        }
    }

    #[tokio::test]
    async fn abandoned_transaction_closes_even_when_lock_is_held() {
        let client = Client::new();
        let transaction = Transaction {
            inner: client.inner.clone(),
            abandoned: client.abandoned.clone(),
            done: false,
        };
        let guard = client.inner.lock().await;
        drop(transaction);
        assert!(client.is_closed());
        drop(guard);
        assert!(!client.is_authenticated().await);
        assert!(matches!(client.simple_query("SELECT 1").await, Err(error)
            if error.kind() == io::ErrorKind::NotConnected));
    }

    #[test]
    fn transport_error_has_no_sqlstate() {
        let error = io::Error::new(io::ErrorKind::ConnectionReset, "reset");
        assert_eq!(SqlState::from_io(&error), None);
    }

    #[test]
    fn transaction_sqlstate_mapping_preserves_raw_code() {
        for (code, kind) in [
            ("42501", SqlErrorKind::PermissionDenied),
            ("40001", SqlErrorKind::SerializationConflict),
            ("40P01", SqlErrorKind::SerializationConflict),
            ("40003", SqlErrorKind::AmbiguousOutcome),
            ("25P02", SqlErrorKind::TransactionAborted),
            ("23505", SqlErrorKind::Other),
        ] {
            let state = SqlState(code.to_owned());
            assert_eq!(state.kind(), kind);
            assert_eq!(state.code(), code);
        }
    }
}
