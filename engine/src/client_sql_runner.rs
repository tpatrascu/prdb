//! Quiet, in-process helper for submitting one autocommit SQL-text package
//! and waiting for its terminal outcome, without printing results or
//! progress to stdout/stderr.
//!
//! This exists for tooling (e.g. `prdb-bench`) that needs to measure the
//! actual request/response round trip of a SQL submission without the
//! fork/exec/dynamic-linker overhead of spawning a fresh `prdb-client`
//! process per request. `prdb-client`'s own interactive-SQL implementation
//! keeps its separate, verbose version of this flow since it also prints
//! result rows and progress to the terminal.

use crate::client_protocol::{ClientCredentials, ClientV2PackageState};
use crate::client_submit::{
    ClientResultEvent, ClientSubmitError, InvocationStatus, StartedInvocation, SubmissionClient,
    TerminalOutcome,
};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutocommitOutcome {
    Completed,
    ResultLost,
    Failed,
    Unknown,
}

/// Coarse latency breakdown for one `run_autocommit_sql_with_timing` call,
/// for benchmark instrumentation only -- phases are measured from the
/// client's perspective and are not wired into any server-side metric.
#[derive(Debug, Clone, Copy, Default)]
pub struct AutocommitTiming {
    /// TCP connect + HELLO + AUTH handshake.
    pub connect_and_auth: Duration,
    /// PREPARE + parameter/SQL-text chunk upload(s) + SEAL.
    pub upload_and_seal: Duration,
    /// Local receipt write/fsync, the START round trip, and draining to the
    /// terminal outcome (i.e. waiting for the server's durable commit).
    pub start_and_drain: Duration,
}

/// Connect, upload, start, and drain one autocommit SQL-text submission to
/// its terminal outcome, discarding any result-row bytes. `receipt` is a
/// scratch file path used for the client's own crash-recovery bookkeeping
/// (see `SubmissionClient::start`); callers may reuse the same path across
/// repeated calls.
pub fn run_autocommit_sql(
    address: SocketAddr,
    credentials: ClientCredentials,
    schema: &str,
    sql: &[u8],
    requested_scope: &[u8],
    receipt: &Path,
    parameters: &mut [u8],
    deadline_ms: u64,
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
    )
    .map(|(outcome, _timing)| outcome)
}

/// Same as `run_autocommit_sql`, but also reports a coarse client-side
/// latency breakdown, for benchmark use.
pub fn run_autocommit_sql_with_timing(
    address: SocketAddr,
    mut credentials: ClientCredentials,
    schema: &str,
    sql: &[u8],
    requested_scope: &[u8],
    receipt: &Path,
    parameters: &mut [u8],
    deadline_ms: u64,
) -> Result<(AutocommitOutcome, AutocommitTiming), String> {
    let mut timing = AutocommitTiming::default();
    let sql_data = crate::client_sql::encode_sql_batch_data(schema, sql)
        .map_err(|error| error.to_string())?;
    let io_timeout = Duration::from_millis(deadline_ms.max(10_000));
    let token_id = credentials.token_id;
    let mut reconciliation_secret = credentials.token_secret;
    let connect_started = Instant::now();
    let mut client = SubmissionClient::connect_repository_interactive_authenticated_with_timeout(
        address,
        token_id,
        &mut credentials.token_secret,
        io_timeout,
    )
    .map_err(|error| error.to_string())?;
    timing.connect_and_auth = connect_started.elapsed();
    let upload_started = Instant::now();
    let invocation_id = client
        .upload_sql_text_and_seal(requested_scope, parameters, &sql_data, deadline_ms)
        .map_err(|error| error.to_string())?;
    timing.upload_and_seal = upload_started.elapsed();
    let start_started = Instant::now();
    let result = match client.start(invocation_id, receipt) {
        Ok(mut started) => drain_to_terminal(&mut started),
        Err(ClientSubmitError::OutcomeUncertain(_)) => {
            drop(client);
            reconcile_uncertain_start(
                address,
                token_id,
                &mut reconciliation_secret,
                io_timeout,
                invocation_id,
                deadline_ms,
            )
        }
        Err(error) => Err(error.to_string()),
    };
    timing.start_and_drain = start_started.elapsed();
    parameters.fill(0);
    result.map(|outcome| (outcome, timing))
}

fn reconcile_uncertain_start(
    address: SocketAddr,
    token_id: [u8; 16],
    token_secret: &mut [u8],
    io_timeout: Duration,
    invocation_id: [u8; 16],
    deadline_ms: u64,
) -> Result<AutocommitOutcome, String> {
    let mut status_client = SubmissionClient::connect_repository_interactive_authenticated_with_timeout(
        address,
        token_id,
        token_secret,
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

fn drain_to_terminal(started: &mut StartedInvocation<'_>) -> Result<AutocommitOutcome, String> {
    loop {
        match started.next_event().map_err(|error| error.to_string())? {
            Some(ClientResultEvent::Data(_)) => continue,
            Some(ClientResultEvent::PackageTerminal {
                state, result_lost, ..
            }) => {
                return Ok(match state {
                    ClientV2PackageState::Completed if result_lost => {
                        AutocommitOutcome::ResultLost
                    }
                    ClientV2PackageState::Completed => AutocommitOutcome::Completed,
                    ClientV2PackageState::Failed => AutocommitOutcome::Failed,
                    _ => AutocommitOutcome::Unknown,
                });
            }
            Some(ClientResultEvent::Terminal(terminal)) => {
                return Ok(match terminal.outcome {
                    TerminalOutcome::Committed => AutocommitOutcome::Completed,
                    TerminalOutcome::Aborted => AutocommitOutcome::Failed,
                    TerminalOutcome::Unknown => AutocommitOutcome::Unknown,
                });
            }
            None => return Err("result stream ended without a terminal outcome".to_owned()),
        }
    }
}
