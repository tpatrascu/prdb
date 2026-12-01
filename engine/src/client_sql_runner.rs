//! Quiet, in-process helper for submitting one autocommit SQL-text package
//! and waiting for its terminal outcome, without printing results or
//! progress to stdout/stderr.
//!
//! This exists for tooling (e.g. `prdb-bench`) that needs to measure the
//! actual request/response round trip of a SQL submission without the
//! fork/exec/dynamic-linker overhead of spawning a fresh `prdb-client`
//! process per request. `prdb-client`'s own interactive-SQL implementation
//! keeps its separate, verbose version of this flow since it also prints
//! result rows and progress to the terminal; both share the connection-reuse
//! and conflict-retry primitives in `client_submit` (`PersistentAutocommitConnection`,
//! `retry_autocommit_conflict`).

use crate::client_protocol::{ClientCredentials, ClientV2PackageState};
use crate::client_submit::{
    ClientResultEvent, ClientSubmitError, InvocationStatus, MAX_CONFLICT_ATTEMPTS,
    PersistentAutocommitConnection, StartedInvocation, SubmissionClient, TerminalOutcome,
    retry_autocommit_conflict,
};
use crate::credentials::TOKEN_SECRET_BYTES;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutocommitOutcome {
    Completed,
    ResultLost,
    /// Aborted for a reason other than a write-write conflict. Carries the
    /// server's `reason_code` (e.g. "query_error", "worker_failure",
    /// "resource_limit", "internal_error") when the terminal event provided
    /// one; empty when it came from a `PackageTerminal` event, whose wire
    /// format has no reason code to carry.
    Failed(String),
    /// Aborted specifically due to an optimistic-concurrency write-write
    /// conflict. `run_autocommit_sql`/`run_autocommit_sql_with_timing` retry
    /// this outcome internally up to `MAX_CONFLICT_ATTEMPTS` times, so
    /// callers normally only observe it if every attempt also conflicted.
    Conflict,
    Unknown,
}

/// Coarse latency breakdown for one `run_autocommit_sql_with_timing` call,
/// for benchmark instrumentation only -- phases are measured from the
/// client's perspective and are not wired into any server-side metric.
/// Phase timings accumulate across attempts. End-to-end latency also includes
/// work outside the phases, such as retry backoff and statement encoding.
#[derive(Debug, Default)]
pub struct AutocommitTiming {
    /// TCP connect + HELLO + AUTH handshake (only paid when a persistent
    /// connection isn't reused).
    pub connect_and_auth: Duration,
    /// PREPARE + parameter/SQL-text chunk upload(s) + SEAL, across every
    /// attempt.
    pub upload_and_seal: Duration,
    /// File and directory sync time for the START receipt.
    pub receipt_sync: Duration,
    /// START and result drain, including outcome reconciliation and
    /// non-sync receipt work.
    pub start_and_drain: Duration,
    /// Correlation IDs for sealed attempts, including conflicts.
    invocation_ids: [[u8; 16]; MAX_CONFLICT_ATTEMPTS as usize],
    attempt_count: usize,
}

impl AutocommitTiming {
    pub fn invocation_ids(&self) -> &[[u8; 16]] {
        &self.invocation_ids[..self.attempt_count]
    }
}

/// Connect-or-reuse, upload, start, and drain one autocommit SQL-text
/// submission to its terminal outcome, discarding any result-row bytes.
/// `receipt` is a scratch file path used for the client's own crash-recovery
/// bookkeeping (see `SubmissionClient::start`); callers may reuse the same
/// path across repeated calls. `persistent` holds an authenticated
/// connection open across calls for the same principal instead of
/// reconnecting every time; pass `&mut None` to always reconnect.
#[expect(
    clippy::too_many_arguments,
    reason = "keeps submission inputs explicit at the call site"
)]
pub fn run_autocommit_sql(
    address: SocketAddr,
    credentials: ClientCredentials,
    schema: &str,
    sql: &[u8],
    requested_scope: &[u8],
    receipt: &Path,
    parameters: &mut [u8],
    deadline_ms: u64,
    persistent: &mut Option<PersistentAutocommitConnection>,
) -> Result<AutocommitOutcome, String> {
    run_autocommit_sql_with_timing(
        address,
        credentials,
        schema,
        sql,
        requested_scope,
        receipt,
        parameters,
        deadline_ms,
        persistent,
    )
    .map(|(outcome, _timing)| outcome)
}

/// Same as `run_autocommit_sql`, but also reports a coarse client-side
/// latency breakdown, for benchmark use.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the autocommit submission inputs"
)]
pub fn run_autocommit_sql_with_timing(
    address: SocketAddr,
    mut credentials: ClientCredentials,
    schema: &str,
    sql: &[u8],
    requested_scope: &[u8],
    receipt: &Path,
    parameters: &mut [u8],
    deadline_ms: u64,
    persistent: &mut Option<PersistentAutocommitConnection>,
) -> Result<(AutocommitOutcome, AutocommitTiming), String> {
    let sql_data =
        crate::client_sql::encode_sql_batch_data(schema, sql).map_err(|error| error.to_string())?;
    let io_timeout = Duration::from_millis(deadline_ms.max(10_000));
    let token_id = credentials.token_id;
    // Preserve one copy of the secret for however many connect attempts this
    // call ends up needing (initial connect, a stale-connection reconnect, an
    // uncertain-outcome reconciliation connect, or more than one of those
    // across retried attempts); each connect call zeroizes whatever buffer
    // it's given, so every connect gets its own throwaway copy of this.
    let master_secret: Zeroizing<[u8; TOKEN_SECRET_BYTES]> =
        Zeroizing::new(credentials.token_secret);
    credentials.token_secret = [0u8; TOKEN_SECRET_BYTES];
    let mut timing = AutocommitTiming::default();

    // Reuse the held connection only if it's authenticated as the same
    // principal this call needs.
    let reused = match persistent.take() {
        Some(held) if held.token_id == token_id => Some(held.client),
        Some(_) | None => None,
    };
    let mut was_reused = reused.is_some();
    let connect_started = Instant::now();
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
    timing.connect_and_auth = connect_started.elapsed();

    let mut client_dropped = false;
    let outcome_result = retry_autocommit_conflict(
        MAX_CONFLICT_ATTEMPTS,
        |attempt_number| -> Result<AutocommitOutcome, String> {
            let upload_started = Instant::now();
            let mut upload = client.upload_sql_text_and_seal(
                requested_scope,
                parameters,
                &sql_data,
                deadline_ms,
            );
            timing.upload_and_seal += upload_started.elapsed();
            if was_reused && matches!(upload, Err(ClientSubmitError::Io(_))) {
                // The held connection went stale (e.g. an idle-timeout close
                // between calls, or the server restarting); drop it and
                // retry once on a fresh one. If the reconnect itself fails
                // (e.g. the server isn't accepting connections yet), mark
                // the connection dropped so the caller doesn't write this
                // now-stale `client` back into `persistent` below -- leaving
                // it in place would make every subsequent call reuse a
                // socket already known to be dead.
                let mut secret_copy = *master_secret;
                let retry_connect_started = Instant::now();
                let fresh =
                    SubmissionClient::connect_repository_interactive_authenticated_with_timeout(
                        address,
                        token_id,
                        &mut secret_copy,
                        io_timeout,
                    );
                timing.connect_and_auth += retry_connect_started.elapsed();
                match fresh {
                    Ok(fresh_client) => {
                        client = fresh_client;
                        was_reused = false;
                        let upload_started = Instant::now();
                        upload = client.upload_sql_text_and_seal(
                            requested_scope,
                            parameters,
                            &sql_data,
                            deadline_ms,
                        );
                        timing.upload_and_seal += upload_started.elapsed();
                    }
                    Err(error) => {
                        client_dropped = true;
                        return Err(error.to_string());
                    }
                }
            }
            let invocation_id = upload.map_err(|error| error.to_string())?;
            timing.attempt_count = attempt_number as usize;
            timing.invocation_ids[timing.attempt_count - 1] = invocation_id;
            let start_started = Instant::now();
            let mut receipt_sync = Duration::ZERO;
            let outcome =
                match client.start_with_receipt_timing(invocation_id, receipt, &mut receipt_sync) {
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
                };
            timing.receipt_sync += receipt_sync;
            timing.start_and_drain += start_started.elapsed().saturating_sub(receipt_sync);
            outcome
        },
        |outcome| matches!(outcome, AutocommitOutcome::Conflict),
        |_attempt_number, _max_attempts| {},
    );
    parameters.fill(0);

    if !client_dropped {
        *persistent = Some(PersistentAutocommitConnection { token_id, client });
    }

    outcome_result.map(|outcome| (outcome, timing))
}

pub(crate) fn reconcile_uncertain_start(
    address: SocketAddr,
    token_id: [u8; 16],
    master_secret: &Zeroizing<[u8; TOKEN_SECRET_BYTES]>,
    io_timeout: Duration,
    invocation_id: [u8; 16],
    deadline_ms: u64,
) -> Result<AutocommitOutcome, String> {
    let mut secret_copy = **master_secret;
    let mut status_client = SubmissionClient::connect_repository_interactive_authenticated_with_timeout(
        address,
        token_id,
        &mut secret_copy,
        io_timeout,
    )
    .map_err(|error| {
        format!(
            "START outcome is uncertain for invocation {invocation_id:02x?}; status lookup failed ({error})"
        )
    })?;
    let deadline = Instant::now() + Duration::from_millis(deadline_ms);
    loop {
        match status_client.status(invocation_id) {
            Ok(InvocationStatus::Committed) => {
                return Err(format!(
                    "invocation {invocation_id:02x?} committed, but its result was lost after an uncertain START reply"
                ));
            }
            Ok(InvocationStatus::Aborted) => {
                return Err(format!(
                    "invocation {invocation_id:02x?} aborted after an uncertain START reply"
                ));
            }
            Ok(InvocationStatus::Unknown | InvocationStatus::Expired) => {
                return Err(format!(
                    "invocation {invocation_id:02x?} has no retained outcome after an uncertain START reply"
                ));
            }
            Ok(
                InvocationStatus::Prepared
                | InvocationStatus::Active
                | InvocationStatus::Committing,
            ) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "invocation {invocation_id:02x?} remains active after an uncertain START reply"
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

pub(crate) fn drain_to_terminal(
    started: &mut StartedInvocation<'_>,
) -> Result<AutocommitOutcome, String> {
    loop {
        match started.next_event().map_err(|error| error.to_string())? {
            Some(ClientResultEvent::Data(_)) => continue,
            Some(ClientResultEvent::PackageTerminal {
                state, result_lost, ..
            }) => {
                return Ok(match state {
                    ClientV2PackageState::Completed if result_lost => AutocommitOutcome::ResultLost,
                    ClientV2PackageState::Completed => AutocommitOutcome::Completed,
                    ClientV2PackageState::Failed => AutocommitOutcome::Failed(String::new()),
                    _ => AutocommitOutcome::Unknown,
                });
            }
            Some(ClientResultEvent::Terminal(terminal)) => {
                return Ok(match terminal.outcome {
                    TerminalOutcome::Committed => AutocommitOutcome::Completed,
                    TerminalOutcome::Aborted if terminal.reason_code == "conflict" => {
                        AutocommitOutcome::Conflict
                    }
                    TerminalOutcome::Aborted => AutocommitOutcome::Failed(terminal.reason_code),
                    TerminalOutcome::Unknown => AutocommitOutcome::Unknown,
                });
            }
            None => return Err("result stream ended without a terminal outcome".to_owned()),
        }
    }
}
