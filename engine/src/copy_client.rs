//! Client-side chunking for the `COPY ... FROM BINARY` bulk-load SQL
//! statement.
//!
//! [`run_copy_chunk`] submits one already-built `(sql, copy_rows)` chunk as
//! a single autocommit `COPY` invocation, reusing the exact connect/retry/
//! drain plumbing `client_sql_runner::run_autocommit_sql` uses for
//! INSERT-text autocommit batches (including persistent-connection reuse
//! across repeated calls) — so a caller with its own worker-pool/channel
//! architecture (e.g. `prdb-bench`) can drop it in wherever it already calls
//! `run_autocommit_sql` per batch. [`run_copy`] is a single-connection
//! convenience wrapper that also does the row-to-chunk batching for callers
//! that don't need their own concurrency.

use crate::client_protocol::ClientCredentials;
use crate::client_sql_runner::{AutocommitOutcome, drain_to_terminal, reconcile_uncertain_start};
use crate::client_submit::{
    ClientSubmitError, MAX_CONFLICT_ATTEMPTS, PersistentAutocommitConnection, SubmissionClient,
    retry_autocommit_conflict,
};
use crate::copy_rows::{CopyRowsError, encode_copy_rows_payload};
use crate::credentials::TOKEN_SECRET_BYTES;
use crate::transaction::InsertInput;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Target rows/bytes per COPY chunk. The server-side admission ceiling
/// (`WorkloadProfileLimits::max_copy_rows_bytes`) is the authoritative bound
/// — these just decide when [`run_copy`] flushes a chunk.
#[derive(Debug, Clone, Copy)]
pub struct CopyClientLimits {
    pub max_rows_per_chunk: u64,
    pub max_bytes_per_chunk: u64,
}

impl CopyClientLimits {
    /// Mirrors `WorkloadProfileLimits::bulk_load()`'s
    /// `copy_chunk_max_rows`/`copy_chunk_max_write_bytes`.
    pub fn from_profile(profile: &crate::workload_profile::WorkloadProfileLimits) -> Self {
        Self {
            max_rows_per_chunk: profile.copy_chunk_max_rows,
            max_bytes_per_chunk: profile.copy_chunk_max_write_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CopyOutcome {
    pub rows_loaded: u64,
    pub chunks_committed: u64,
}

/// Client-side observations of each COPY attempt. A failed upload may not
/// have an invocation ID. A reconnect after a stale connection is separate
/// from a retry after a confirmed commit conflict.
pub struct CopyAttempt {
    pub attempt: u32,
    pub invocation_id: Option<[u8; 16]>,
    pub upload_and_seal: Duration,
    pub outcome: &'static str,
}

#[derive(Debug)]
pub enum CopyError {
    /// Row `index` (0-based, within the whole `rows` iterator) didn't match
    /// `columns.len()` cells.
    RowShapeMismatch {
        index: u64,
        cell_count: usize,
    },
    EncodeRows(CopyRowsError),
    Submit(String),
}

impl std::fmt::Display for CopyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RowShapeMismatch { index, cell_count } => write!(
                formatter,
                "COPY row {index} has {cell_count} cells, expected one per column"
            ),
            Self::EncodeRows(error) => {
                write!(formatter, "failed to encode copy_rows payload: {error}")
            }
            Self::Submit(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CopyError {}

/// Build `COPY <table> [(<cols>)] FROM BINARY` SQL text. `columns` names the
/// target column for each cell in a row, in order; pass an empty slice to
/// bind positionally against the table's full column list instead.
pub fn build_copy_sql(table: &str, columns: &[&str]) -> Vec<u8> {
    let mut sql = format!("COPY {table}");
    if !columns.is_empty() {
        sql.push_str(" (");
        sql.push_str(&columns.join(", "));
        sql.push(')');
    }
    sql.push_str(" FROM BINARY");
    sql.into_bytes()
}

/// Encode one chunk's rows into a `CPY1` payload (see `copy_rows.rs`).
pub fn encode_copy_chunk(
    column_schema: &[crate::tuple::ColumnSchema],
    rows: &[Vec<InsertInput>],
) -> Result<Vec<u8>, CopyRowsError> {
    encode_copy_rows_payload(column_schema, rows.iter().map(Vec::as_slice))
}

/// Submit one already-built `COPY` statement (`sql`, PSQ1-wrapped via
/// `encode_sql_batch_data` by the caller — see `run_copy` for an example)
/// plus its `CPY1` row payload as a single autocommit invocation, and wait
/// for its terminal outcome. Mirrors
/// `client_sql_runner::run_autocommit_sql`'s connection-reuse, stale-retry,
/// and conflict-retry behavior exactly, so a caller already structured
/// around that function (persistent connection per worker thread, one call
/// per unit of work) can submit COPY chunks the same way.
#[allow(clippy::too_many_arguments)]
pub fn run_copy_chunk(
    address: SocketAddr,
    credentials: ClientCredentials,
    sql_data: &[u8],
    copy_rows_payload: &[u8],
    requested_scope: &[u8],
    receipt: &Path,
    deadline_ms: u64,
    persistent: &mut Option<PersistentAutocommitConnection>,
) -> Result<AutocommitOutcome, String> {
    run_copy_chunk_observed(
        address,
        credentials,
        sql_data,
        copy_rows_payload,
        requested_scope,
        receipt,
        deadline_ms,
        persistent,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_copy_chunk_observed(
    address: SocketAddr,
    mut credentials: ClientCredentials,
    sql_data: &[u8],
    copy_rows_payload: &[u8],
    requested_scope: &[u8],
    receipt: &Path,
    deadline_ms: u64,
    persistent: &mut Option<PersistentAutocommitConnection>,
    mut observer: Option<&mut dyn FnMut(CopyAttempt)>,
) -> Result<AutocommitOutcome, String> {
    let io_timeout = Duration::from_millis(deadline_ms.max(10_000));
    let token_id = credentials.token_id;
    let master_secret: Zeroizing<[u8; TOKEN_SECRET_BYTES]> =
        Zeroizing::new(credentials.token_secret);
    credentials.token_secret = [0u8; TOKEN_SECRET_BYTES];

    let reused = match persistent.take() {
        Some(held) if held.token_id == token_id => Some(held.client),
        Some(_) | None => None,
    };
    let mut was_reused = reused.is_some();
    let mut client = match reused {
        Some(client) => client,
        None => {
            let mut secret_copy = *master_secret;
            SubmissionClient::connect_repository_interactive_authenticated_with_timeout(
                address,
                token_id,
                &mut secret_copy,
                io_timeout,
            )
            .map_err(|error| error.to_string())?
        }
    };

    let mut client_dropped = false;
    let outcome_result = retry_autocommit_conflict(
        MAX_CONFLICT_ATTEMPTS,
        |attempt| -> Result<AutocommitOutcome, String> {
            let mut upload_started = observer.is_some().then(Instant::now);
            let mut upload = client.upload_sql_text_with_copy_rows_and_seal(
                requested_scope,
                sql_data,
                copy_rows_payload,
                deadline_ms,
            );
            if was_reused && matches!(upload, Err(ClientSubmitError::Io(_))) {
                if let (Some(observer), Some(started)) = (observer.as_mut(), upload_started) {
                    observer(CopyAttempt {
                        attempt,
                        invocation_id: None,
                        upload_and_seal: started.elapsed(),
                        outcome: "stale_connection",
                    });
                }
                let mut secret_copy = *master_secret;
                client =
                    SubmissionClient::connect_repository_interactive_authenticated_with_timeout(
                        address,
                        token_id,
                        &mut secret_copy,
                        io_timeout,
                    )
                    .map_err(|error| error.to_string())?;
                was_reused = false;
                upload_started = observer.is_some().then(Instant::now);
                upload = client.upload_sql_text_with_copy_rows_and_seal(
                    requested_scope,
                    sql_data,
                    copy_rows_payload,
                    deadline_ms,
                );
            }
            let upload_and_seal = upload_started.map(|started| started.elapsed());
            let invocation_id = upload.as_ref().ok().copied();
            let result = upload
                .map_err(|error| error.to_string())
                .and_then(|invocation_id| match client.start(invocation_id, receipt) {
                    Ok(mut started) => drain_to_terminal(&mut started),
                    Err(ClientSubmitError::OutcomeUncertain(_)) => {
                        client_dropped = true;
                        reconcile_uncertain_start(
                            address,
                            token_id,
                            &master_secret,
                            io_timeout,
                            invocation_id,
                            deadline_ms,
                        )
                    }
                    Err(error) => Err(error.to_string()),
                });
            if let (Some(observer), Some(upload_and_seal)) = (observer.as_mut(), upload_and_seal) {
                observer(CopyAttempt {
                    attempt,
                    invocation_id,
                    upload_and_seal,
                    outcome: match result {
                        Ok(AutocommitOutcome::Completed) => "committed",
                        Ok(AutocommitOutcome::ResultLost) => "result_lost",
                        Ok(AutocommitOutcome::Conflict) => "conflict",
                        Ok(AutocommitOutcome::Failed) => "failed",
                        Ok(AutocommitOutcome::Unknown) => "unknown",
                        Err(_) if invocation_id.is_none() => "upload_error",
                        Err(_) => "start_or_drain_error",
                    },
                });
            }
            result
        },
        |outcome| matches!(outcome, AutocommitOutcome::Conflict),
        |_attempt_number, _max_attempts| {},
    );
    if !client_dropped {
        *persistent = Some(PersistentAutocommitConnection { token_id, client });
    }
    outcome_result
}

/// Load `rows` into `table` via a sequence of autocommit `COPY` invocations
/// on one connection, each covering at most `limits.max_rows_per_chunk`
/// rows. See [`run_copy_chunk`] for per-chunk submission semantics.
///
/// Each chunk commits independently (matching `StageInserts`'s existing
/// abort-on-first-failure semantics): if a row in chunk K fails a
/// constraint, chunk K aborts in full and `run_copy` returns an error;
/// chunks `0..K` are already durably committed and are not rolled back.
#[allow(clippy::too_many_arguments)]
pub fn run_copy(
    address: SocketAddr,
    credentials: ClientCredentials,
    schema: &str,
    table: &str,
    columns: &[&str],
    column_schema: &[crate::tuple::ColumnSchema],
    rows: impl Iterator<Item = Vec<InsertInput>>,
    limits: &CopyClientLimits,
    requested_scope: &[u8],
    receipt: &Path,
    deadline_ms: u64,
) -> Result<CopyOutcome, CopyError> {
    let sql_data =
        crate::client_sql::encode_sql_batch_data(schema, &build_copy_sql(table, columns))
            .map_err(|error| CopyError::Submit(error.to_string()))?;
    let token_id = credentials.token_id;
    let master_secret: Zeroizing<[u8; TOKEN_SECRET_BYTES]> =
        Zeroizing::new(credentials.token_secret);

    let mut outcome = CopyOutcome::default();
    let mut chunk: Vec<Vec<InsertInput>> = Vec::new();
    let mut row_index: u64 = 0;
    let mut rows = rows.peekable();
    let mut persistent = None;
    loop {
        let Some(row) = rows.next() else { break };
        if row.len() != column_schema.len() {
            return Err(CopyError::RowShapeMismatch {
                index: row_index,
                cell_count: row.len(),
            });
        }
        chunk.push(row);
        row_index += 1;
        let chunk_full = chunk.len() as u64 >= limits.max_rows_per_chunk || rows.peek().is_none();
        if !chunk_full {
            continue;
        }
        let copy_rows_payload =
            encode_copy_chunk(column_schema, &chunk).map_err(CopyError::EncodeRows)?;
        let call_credentials = ClientCredentials {
            token_id,
            token_secret: *master_secret,
        };
        let chunk_outcome = run_copy_chunk(
            address,
            call_credentials,
            &sql_data,
            &copy_rows_payload,
            requested_scope,
            receipt,
            deadline_ms,
            &mut persistent,
        )
        .map_err(CopyError::Submit)?;
        match chunk_outcome {
            AutocommitOutcome::Completed | AutocommitOutcome::ResultLost => {
                outcome.rows_loaded += chunk.len() as u64;
                outcome.chunks_committed += 1;
            }
            other => {
                return Err(CopyError::Submit(format!(
                    "COPY chunk ending at row {row_index} did not commit: {other:?}"
                )));
            }
        }
        chunk.clear();
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_positional_and_column_list_copy_statements() {
        assert_eq!(build_copy_sql("widgets", &[]), b"COPY widgets FROM BINARY");
        assert_eq!(
            build_copy_sql("widgets", &["label", "id"]),
            b"COPY widgets (label, id) FROM BINARY"
        );
    }
}
