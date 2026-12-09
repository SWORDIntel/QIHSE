//! Buffered PostgreSQL cursor backed by the authenticated `Client::query` path.

use crate::{Client, Row};
use std::collections::VecDeque;
use std::io;
use tokio_postgres::types::ToSql;

/// Column metadata captured from a query result set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDescription {
    pub name: String,
    pub type_name: String,
    pub type_oid: u32,
}

/// A buffered cursor. The client connection must still be driven while executing.
/// This is not a streaming cursor or a DB-API transaction/COPY adapter.
pub struct PgCursor<'a> {
    client: &'a Client,
    rows: VecDeque<Row>,
    description: Option<Vec<ColumnDescription>>,
    rowcount: isize,
    /// Default number of rows returned by `fetchmany(None)`.
    pub arraysize: usize,
    closed: bool,
}

impl<'a> PgCursor<'a> {
    pub(crate) fn new(client: &'a Client) -> Self {
        Self {
            client,
            rows: VecDeque::new(),
            description: None,
            rowcount: -1,
            arraysize: 100,
            closed: false,
        }
    }

    fn ensure_open(&self) -> io::Result<()> {
        if self.closed {
            Err(io::Error::new(io::ErrorKind::NotConnected, "cursor is closed"))
        } else {
            Ok(())
        }
    }

    fn clear_result(&mut self) {
        self.rows.clear();
        self.description = None;
        self.rowcount = -1;
    }

    /// Replaces the buffered result. A failed query leaves no previous rows or metadata.
    ///
    /// Note: `description` is populated from the returned rows' columns when at least one
    /// row is returned over `Client::query`; if 0 rows are returned, `description` is `None`.
    pub async fn execute(&mut self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> io::Result<()> {
        self.clear_result();
        self.ensure_open()?;
        let rows = self.client.query(sql, params).await?;
        self.rowcount = isize::try_from(rows.len()).unwrap_or(isize::MAX);
        self.description = rows.first().and_then(|row| {
            let cols = row.columns();
            if cols.is_empty() {
                None
            } else {
                Some(
                    cols.iter()
                        .map(|col| ColumnDescription {
                            name: col.name().to_owned(),
                            type_name: col.type_().name().to_owned(),
                            type_oid: col.type_().oid(),
                        })
                        .collect(),
                )
            }
        });
        self.rows = rows.into();
        Ok(())
    }

    /// Executes a non-row-returning statement (e.g. INSERT/UPDATE/DELETE) and updates `rowcount`.
    pub async fn execute_dml(
        &mut self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> io::Result<u64> {
        self.clear_result();
        self.ensure_open()?;
        let affected = self.client.execute(sql, params).await?;
        self.rowcount = isize::try_from(affected).unwrap_or(isize::MAX);
        Ok(affected)
    }

    /// Executes a statement across each parameter slice, returning total affected rows.
    /// An error on any parameter set clears prior metadata/rows and resets `rowcount` to `-1`.
    pub async fn executemany(
        &mut self,
        sql: &str,
        param_sets: &[&[&(dyn ToSql + Sync)]],
    ) -> io::Result<u64> {
        self.clear_result();
        self.ensure_open()?;
        let mut total: u64 = 0;
        for params in param_sets {
            match self.client.execute(sql, params).await {
                Ok(affected) => {
                    total = total.saturating_add(affected);
                }
                Err(err) => {
                    self.rowcount = -1;
                    return Err(err);
                }
            }
        }
        self.rowcount = isize::try_from(total).unwrap_or(isize::MAX);
        Ok(total)
    }

    pub fn description(&self) -> Option<&[ColumnDescription]> {
        self.description.as_deref()
    }

    pub fn rowcount(&self) -> isize {
        self.rowcount
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn set_arraysize(&mut self, size: usize) -> io::Result<()> {
        if size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "arraysize must be at least 1",
            ));
        }
        self.arraysize = size;
        Ok(())
    }

    pub fn fetchone(&mut self) -> io::Result<Option<Row>> {
        self.ensure_open()?;
        Ok(self.rows.pop_front())
    }

    pub fn fetchmany(&mut self, size: Option<usize>) -> io::Result<Vec<Row>> {
        self.ensure_open()?;
        Ok(drain(&mut self.rows, size.unwrap_or(self.arraysize)))
    }

    pub fn fetchall(&mut self) -> io::Result<Vec<Row>> {
        self.ensure_open()?;
        Ok(self.rows.drain(..).collect())
    }

    /// Releases buffered rows and metadata and permanently closes this cursor.
    pub fn close(&mut self) {
        self.clear_result();
        self.closed = true;
    }
}

fn drain<T>(rows: &mut VecDeque<T>, size: usize) -> Vec<T> {
    rows.drain(..size.min(rows.len())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffered_fetch_respects_size_order_and_exhaustion() {
        let mut rows = VecDeque::from([1, 2, 3]);
        assert!(drain(&mut rows, 0).is_empty());
        assert_eq!(drain(&mut rows, 2), vec![1, 2]);
        assert_eq!(drain(&mut rows, usize::MAX), vec![3]);
        assert!(drain(&mut rows, 1).is_empty());
    }
}
