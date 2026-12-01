//! Supervisor-only transaction finalization over a provisioned local channel.

use crate::audit::{AuditAction, AuditEvent, AuditResult};
use crate::ipc::{DispatchError, IpcFrame, Operation, ServiceRole, authorize_operation};
use crate::outcome::OutcomeStatus;
use crate::query_abi as generated;
pub use crate::query_abi::{
    SUPERVISOR_ADMIN_CANCEL_REQUEST_HEADER_BYTES,
    SUPERVISOR_ADMIN_CANCEL_REQUEST_INVOCATION_ID_OFFSET,
    SUPERVISOR_ADMIN_CANCEL_REQUEST_REASON_CODE_OFFSET,
    SUPERVISOR_ADMIN_CANCEL_REQUEST_VERSION_OFFSET, SUPERVISOR_CANCEL_RESULT_SIMPLE_HEADER_BYTES,
    SUPERVISOR_CANCEL_RESULT_SIMPLE_STATUS_OFFSET, SUPERVISOR_CANCEL_RESULT_SIMPLE_VERSION_OFFSET,
    SUPERVISOR_CANCEL_RESULT_TERMINAL_COMMIT_SEQUENCE_OFFSET,
    SUPERVISOR_CANCEL_RESULT_TERMINAL_HEADER_BYTES,
    SUPERVISOR_CANCEL_RESULT_TERMINAL_OUTCOME_STATUS_OFFSET,
    SUPERVISOR_CANCEL_RESULT_TERMINAL_RETENTION_DEADLINE_OFFSET,
    SUPERVISOR_CANCEL_RESULT_TERMINAL_STATUS_OFFSET,
    SUPERVISOR_CANCEL_RESULT_TERMINAL_VERSION_OFFSET,
    SUPERVISOR_INVOCATION_CONTROL_REQUEST_HEADER_BYTES, SUPERVISOR_PAYLOAD_VERSION,
};
use crate::storage_manager::{
    AdministrativeCancellationError, AdministrativeCancellationResult, InvocationStatus,
    InvocationStatusError, OwnerCancellationResult, StorageManager,
};
use crate::transaction::{InvocationTransaction, TransactionError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

pub const MAX_SUPERVISOR_REQUESTS_PER_CONNECTION: usize = 16;

static GATEWAY_RESULT_BYTES_RELAYED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Payload bytes written from the supervisor to gateway result channels since
/// this process started. Frame headers and failed writes are excluded.
pub fn gateway_result_bytes_relayed_total() -> u64 {
    GATEWAY_RESULT_BYTES_RELAYED_TOTAL.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StatisticsMaintenanceTickOutcome {
    NoTable,
    FreshRecord,
    Collected(crate::statistics::StatisticsCollectionOutcome),
    Skipped,
}

pub(crate) fn run_statistics_maintenance_tick(
    manager: &StorageManager<'_>,
    after_table_id: &mut Option<[u8; 16]>,
) -> Result<StatisticsMaintenanceTickOutcome, crate::statistics::StatisticsMaintenanceError> {
    let Some(table_id) = manager.next_committed_population_table_id(*after_table_id)? else {
        return Ok(StatisticsMaintenanceTickOutcome::NoTable);
    };
    *after_table_id = Some(table_id);
    if manager
        .current_committed_population_record(table_id)?
        .is_some()
    {
        return Ok(StatisticsMaintenanceTickOutcome::FreshRecord);
    }
    match manager.collect_committed_table_population(table_id) {
        Ok(outcome) => Ok(StatisticsMaintenanceTickOutcome::Collected(outcome)),
        Err(crate::statistics::StatisticsMaintenanceError::Busy)
        | Err(crate::statistics::StatisticsMaintenanceError::InvalidRequest) => {
            Ok(StatisticsMaintenanceTickOutcome::Skipped)
        }
        Err(error) => Err(error),
    }
}

fn record_gateway_result_bytes(bytes: usize) {
    let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
    saturating_add_counter(&GATEWAY_RESULT_BYTES_RELAYED_TOTAL, bytes);
}

fn saturating_add_counter(counter: &AtomicU64, amount: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(amount);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

#[derive(Debug)]
pub enum SupervisorRequestError {
    InvalidPayload,
    Dispatch(DispatchError),
    Cancellation(AdministrativeCancellationError),
    Status(InvocationStatusError),
    Transaction(TransactionError),
}

#[derive(Debug)]
pub enum GatewayRequestError {
    InvalidPayload,
    ClockUnavailable,
    Dispatch(DispatchError),
    Client(crate::client_protocol::ClientSessionError),
    Start(crate::client_protocol::ClientStartError),
    Staging(crate::supervisor::StagingError),
}

impl std::fmt::Display for GatewayRequestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "gateway request failed: {self:?}")
    }
}

impl std::error::Error for GatewayRequestError {}

pub enum GatewayClientDispatch<'db> {
    Response(IpcFrame),
    Started {
        response: IpcFrame,
        invocation: crate::storage_manager::SupervisorInvocation<'db>,
        submission: crate::supervisor::SealedSubmission,
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        executor: Option<Box<crate::executor_launcher::RunningExecutor>>,
    },
}

pub enum GatewayClientServiceEvent<'db> {
    Disconnected,
    Started {
        request_id: u64,
        invocation: crate::storage_manager::SupervisorInvocation<'db>,
        submission: crate::supervisor::SealedSubmission,
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        executor: Option<Box<crate::executor_launcher::RunningExecutor>>,
    },
}

struct InteractivePackageStart {
    invocation_id: [u8; 16],
    owner: crate::supervisor::StagingOwner,
    identity: crate::supervisor::InteractivePackageIdentity,
    token_id: [u8; 16],
    token_secret: zeroize::Zeroizing<[u8; crate::credentials::TOKEN_SECRET_BYTES]>,
    actor: Option<crate::client_protocol::ClientStartActorCredentials>,
}

fn split_gateway_protocol_prefix(payload: &[u8]) -> Result<(u16, &[u8]), GatewayRequestError> {
    let (&major, payload) = payload
        .split_first()
        .ok_or(GatewayRequestError::InvalidPayload)?;
    if !matches!(major, 1 | 2) {
        return Err(GatewayRequestError::InvalidPayload);
    }
    Ok((u16::from(major), payload))
}

#[derive(Clone, Copy, Debug)]
pub struct GatewayAdmissionConfig {
    /// Outcome retention interval from each START or ADMIN request, in
    /// microseconds. `i64::MAX` retains outcomes indefinitely.
    pub retention_period_us: i64,
    pub max_rows: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionDeadlineError {
    InvalidPeriod,
    ClockUnavailable,
}

impl GatewayAdmissionConfig {
    pub fn retention_deadline_us(self) -> Result<i64, RetentionDeadlineError> {
        if self.retention_period_us <= 0 {
            return Err(RetentionDeadlineError::InvalidPeriod);
        }
        if self.retention_period_us == i64::MAX {
            return Ok(i64::MAX);
        }
        crate::credentials::now_unix_micros()
            .and_then(|now| now.checked_add(self.retention_period_us))
            .ok_or(RetentionDeadlineError::ClockUnavailable)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Debug)]
pub struct GatewayExecutorConfig {
    pub cgroup_parent: std::path::PathBuf,
    /// Host-level cgroup v2 ceiling for worker invocations.
    pub resource_limits: crate::linux_sandbox::WorkerResourceLimits,
    pub launch: crate::executor_launcher::ExecutorLaunchConfig,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl GatewayExecutorConfig {
    pub fn clamp_resource_limits(
        &self,
        profile: &crate::workload_profile::WorkloadProfileLimits,
    ) -> crate::linux_sandbox::WorkerResourceLimits {
        let requested = profile.worker_resource_limits();
        crate::linux_sandbox::WorkerResourceLimits {
            cpu_quota_micros: requested
                .cpu_quota_micros
                .min(self.resource_limits.cpu_quota_micros),
            cpu_period_micros: self.resource_limits.cpu_period_micros,
            memory_max_bytes: requested
                .memory_max_bytes
                .min(self.resource_limits.memory_max_bytes),
            max_processes: requested
                .max_processes
                .min(self.resource_limits.max_processes),
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Debug)]
pub struct GatewayServiceRuntimeConfig {
    pub admission: GatewayAdmissionConfig,
    pub executor: GatewayExecutorConfig,
    pub listener: GatewayServiceListenerConfig,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
pub struct GatewayServiceListenerConfig {
    pub expected_gateway_uid: u32,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub accept_poll_interval: Duration,
    pub outcome_maintenance_interval: Duration,
    pub outcome_maintenance_batch: usize,
    pub statistics_maintenance_interval: Duration,
}

#[cfg(unix)]
#[derive(Debug)]
pub enum GatewayServiceListenerError {
    InvalidConfig,
    StorageReopenRequired,
    Staging(crate::supervisor::StagingError),
    OutcomeMaintenance(crate::outcome::OutcomeMaintenanceError),
    StatisticsMaintenance(crate::statistics::StatisticsMaintenanceError),
    InteractiveTransaction(crate::storage_manager::InteractiveTransactionError),
    Io(io::Error),
    WorkerPanicked,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug)]
pub enum GatewayServiceRecoveryError {
    Bind(io::Error),
    Manager(crate::storage_manager::StorageManagerInitError),
    Listener(GatewayServiceListenerError),
    Bootstrap(crate::bootstrap::BootstrapError),
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl std::fmt::Display for GatewayServiceRecoveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "gateway service recovery failed: {self:?}")
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl std::error::Error for GatewayServiceRecoveryError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayAbortReason {
    QueryError,
    WorkerFailure,
    Cancelled,
    Deadline,
    ResourceLimit,
    InternalError,
    /// An optimistic-concurrency write-write conflict (`CommitError::Conflict`),
    /// distinct from a generic `QueryError` so clients can safely retry just
    /// this reason without risking masking unrelated bugs.
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayTerminalDecision {
    Commit,
    Abort(GatewayAbortReason),
}

#[derive(Debug)]
pub enum GatewayTerminalRelayError {
    Io(io::Error),
    Frame(crate::ipc::FrameError),
    Invocation(crate::storage_manager::SupervisorInvocationError),
    Status(InvocationStatusError),
    InvalidStorageResponse,
    HandlerPanicked,
}

impl std::fmt::Display for GatewayTerminalRelayError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "gateway terminal relay failed: {self:?}")
    }
}

impl std::error::Error for GatewayTerminalRelayError {}

pub fn send_gateway_result_data_event<W: Write>(
    stream: &mut W,
    start_request_id: u64,
    payload: Vec<u8>,
) -> Result<(), crate::ipc::FrameError> {
    if payload.len() > crate::client_protocol::CLIENT_MAX_PAYLOAD_BYTES {
        return Err(crate::ipc::FrameError::PayloadTooLarge);
    }
    let payload_bytes = payload.len();
    crate::ipc::write_frame(
        stream,
        &IpcFrame {
            operation: Operation::GatewayResultData as u16,
            request_id: start_request_id,
            payload,
        },
    )?;
    record_gateway_result_bytes(payload_bytes);
    Ok(())
}

/// Commit or abort through storage's terminal authority, then emit TERMINAL
/// only after its correlated response confirms the durable decision.
pub fn finalize_gateway_invocation_and_send_terminal<'db, W: Write>(
    invocation: &mut crate::storage_manager::SupervisorInvocation<'db>,
    result_stream: &mut W,
    start_request_id: u64,
    decision: GatewayTerminalDecision,
) -> Result<(), GatewayTerminalRelayError> {
    let operation = match decision {
        GatewayTerminalDecision::Commit => Operation::FinalizeTransaction,
        GatewayTerminalDecision::Abort(_) => Operation::AbortTransaction,
    };
    let (mut storage_stream, mut supervisor_stream) =
        UnixStream::pair().map_err(GatewayTerminalRelayError::Io)?;
    let response = std::thread::scope(|scope| {
        let handler = scope.spawn(|| invocation.serve_terminal(&mut storage_stream));
        crate::ipc::write_frame(
            &mut supervisor_stream,
            &IpcFrame {
                operation: operation as u16,
                request_id: 1,
                payload: encode_terminal_request(operation)
                    .ok_or(GatewayTerminalRelayError::InvalidStorageResponse)?,
            },
        )
        .map_err(GatewayTerminalRelayError::Frame)?;
        // Join before reading: a failed storage decision can close the handler
        // without producing a response frame. Reading first would wait forever
        // because this side still owns the peer stream.
        handler
            .join()
            .map_err(|_| GatewayTerminalRelayError::HandlerPanicked)?
            .map_err(GatewayTerminalRelayError::Invocation)?;
        let response = crate::ipc::read_frame(&mut supervisor_stream)
            .map_err(GatewayTerminalRelayError::Frame)?
            .ok_or(GatewayTerminalRelayError::InvalidStorageResponse)?;
        Ok::<_, GatewayTerminalRelayError>(response)
    })?;
    let valid = response.operation == operation as u16
        && response.request_id == 1
        && valid_terminal_response(operation, &response.payload);
    if !valid {
        return Err(GatewayTerminalRelayError::InvalidStorageResponse);
    }
    let (outcome, reason_code) = match decision {
        GatewayTerminalDecision::Commit => ("committed", "success"),
        GatewayTerminalDecision::Abort(reason) => (
            "aborted",
            match reason {
                GatewayAbortReason::QueryError => "query_error",
                GatewayAbortReason::WorkerFailure => "worker_failure",
                GatewayAbortReason::Cancelled => "cancelled",
                GatewayAbortReason::Deadline => "deadline",
                GatewayAbortReason::ResourceLimit => "resource_limit",
                GatewayAbortReason::InternalError => "internal_error",
                GatewayAbortReason::Conflict => "conflict",
            },
        ),
    };
    let invocation_id = invocation
        .invocation_id()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let payload = format!(
        "{{\"invocation_id\":\"{invocation_id}\",\"outcome\":\"{outcome}\",\"reason_code\":\"{reason_code}\"}}"
    )
    .into_bytes();
    crate::ipc::write_frame(
        result_stream,
        &IpcFrame {
            operation: Operation::GatewayTerminal as u16,
            request_id: start_request_id,
            payload,
        },
    )
    .map_err(GatewayTerminalRelayError::Frame)
}

/// Emit a terminal event only after an owner-scoped storage status confirms a
/// retained durable outcome. This covers worker-failure aborts and ambiguous
/// terminal replies without inventing an outcome from process or socket state.
pub fn send_gateway_terminal_for_confirmed_outcome<'db, W: Write>(
    manager: &StorageManager<'db>,
    invocation: &crate::storage_manager::SupervisorInvocation<'_>,
    result_stream: &mut W,
    start_request_id: u64,
    aborted_reason: GatewayAbortReason,
) -> Result<GatewayTerminalDecision, GatewayTerminalRelayError> {
    let now_us = crate::credentials::now_unix_micros()
        .ok_or(GatewayTerminalRelayError::InvalidStorageResponse)?;
    let snapshot = manager
        .get_invocation_status(
            invocation.invocation_id(),
            invocation.principal_id(),
            now_us,
        )
        .map_err(GatewayTerminalRelayError::Status)?
        .ok_or(GatewayTerminalRelayError::InvalidStorageResponse)?;
    let outcome = match snapshot.status {
        InvocationStatus::Terminal(outcome) => outcome,
        InvocationStatus::Active { .. } | InvocationStatus::Committing { .. } => {
            return Err(GatewayTerminalRelayError::InvalidStorageResponse);
        }
    };
    let decision = match outcome.status {
        OutcomeStatus::Committed => GatewayTerminalDecision::Commit,
        OutcomeStatus::Aborted => GatewayTerminalDecision::Abort(aborted_reason),
    };
    let reason_code = match decision {
        GatewayTerminalDecision::Commit => "success",
        GatewayTerminalDecision::Abort(reason) => gateway_abort_reason_code(reason),
    };
    let invocation_id = invocation
        .invocation_id()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let outcome_name = match decision {
        GatewayTerminalDecision::Commit => "committed",
        GatewayTerminalDecision::Abort(_) => "aborted",
    };
    let payload = format!(
        "{{\"invocation_id\":\"{invocation_id}\",\"outcome\":\"{outcome_name}\",\"reason_code\":\"{reason_code}\"}}"
    )
    .into_bytes();
    crate::ipc::write_frame(
        result_stream,
        &IpcFrame {
            operation: Operation::GatewayTerminal as u16,
            request_id: start_request_id,
            payload,
        },
    )
    .map_err(GatewayTerminalRelayError::Frame)?;
    Ok(decision)
}

/// Run the trusted worker/result/storage sequence and emit exactly the
/// storage-confirmed terminal event. A nonzero worker exit, result relay error,
/// cancellation, or commit rejection is reported as aborted only after a
/// durable owner-scoped status lookup confirms ABORTED.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn observe_executor_relay_and_finalize_gateway<'db>(
    manager: &StorageManager<'db>,
    invocation: &mut crate::storage_manager::SupervisorInvocation<'_>,
    executor: &mut crate::executor_launcher::RunningExecutor,
    result_stream: &mut UnixStream,
    start_request_id: u64,
) -> Result<GatewayTerminalDecision, GatewayTerminalRelayError> {
    observe_executor_relay_and_finalize_gateway_with_optimizer_planner_observer(
        manager,
        invocation,
        executor,
        result_stream,
        start_request_id,
        |_, _| {},
    )
}

/// Observe an executor, relay its provisional results, and emit the durable
/// terminal event while exposing optimizer planner requests at the storage
/// dispatch boundary. The observer runs on the storage handler thread without
/// holding the invocation lock.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[doc(hidden)]
pub fn observe_executor_relay_and_finalize_gateway_with_optimizer_planner_observer<'db, O>(
    manager: &StorageManager<'db>,
    invocation: &mut crate::storage_manager::SupervisorInvocation<'_>,
    executor: &mut crate::executor_launcher::RunningExecutor,
    result_stream: &mut UnixStream,
    start_request_id: u64,
    optimizer_planner_observer: O,
) -> Result<GatewayTerminalDecision, GatewayTerminalRelayError>
where
    O: Fn(u16, u64) + Send + Sync,
{
    let observation_started = std::time::Instant::now();
    let observation = observe_executor_and_relay_results_with_optimizer_planner_observer(
        executor,
        invocation,
        result_stream,
        start_request_id,
        optimizer_planner_observer,
    );
    if crate::copy_timing::enabled() {
        eprintln!(
            "prdb_work id={:032x} worker_and_relay_us={}",
            u128::from_be_bytes(invocation.invocation_id()),
            observation_started.elapsed().as_micros()
        );
    }
    match observation {
        Ok(status) if status.success() => {
            match finalize_gateway_invocation_and_send_terminal(
                invocation,
                result_stream,
                start_request_id,
                GatewayTerminalDecision::Commit,
            ) {
                Ok(()) => Ok(GatewayTerminalDecision::Commit),
                Err(commit_error) => {
                    match send_gateway_terminal_for_confirmed_outcome(
                        manager,
                        invocation,
                        result_stream,
                        start_request_id,
                        GatewayAbortReason::QueryError,
                    ) {
                        Ok(decision) => Ok(decision),
                        Err(_) => Err(commit_error),
                    }
                }
            }
        }
        Ok(_) => send_gateway_terminal_for_confirmed_outcome(
            manager,
            invocation,
            result_stream,
            start_request_id,
            GatewayAbortReason::WorkerFailure,
        ),
        Err(error) => {
            let reason = gateway_abort_reason_for_observation(&error);
            // A cancellation or relay failure can race with a successful
            // worker exit. In that case observation has established that the
            // worker is gone, but no worker error path has durably aborted
            // the transaction. Request the abort through the normal terminal
            // storage path before looking up the outcome. If an earlier
            // worker failure already aborted it, the terminal request is
            // rejected and the owner-scoped lookup below confirms that result.
            match finalize_gateway_invocation_and_send_terminal(
                invocation,
                result_stream,
                start_request_id,
                GatewayTerminalDecision::Abort(reason),
            ) {
                Ok(()) => Ok(GatewayTerminalDecision::Abort(reason)),
                Err(abort_error) => match send_gateway_terminal_for_confirmed_outcome(
                    manager,
                    invocation,
                    result_stream,
                    start_request_id,
                    reason,
                ) {
                    Ok(decision) => Ok(decision),
                    Err(_) => Err(abort_error),
                },
            }
        }
    }
}

fn gateway_abort_reason_for_observation(
    error: &crate::storage_manager::SupervisorInvocationError,
) -> GatewayAbortReason {
    match error {
        crate::storage_manager::SupervisorInvocationError::WorkerExited(_) => {
            GatewayAbortReason::WorkerFailure
        }
        crate::storage_manager::SupervisorInvocationError::Deadline(_) => {
            GatewayAbortReason::Deadline
        }
        crate::storage_manager::SupervisorInvocationError::Transaction(
            crate::transaction::TransactionError::Commit(crate::commit::CommitError::Conflict),
        ) => GatewayAbortReason::Conflict,
        crate::storage_manager::SupervisorInvocationError::Transaction(_) => {
            GatewayAbortReason::QueryError
        }
        crate::storage_manager::SupervisorInvocationError::Executor(_)
        | crate::storage_manager::SupervisorInvocationError::Planner(_) => {
            GatewayAbortReason::QueryError
        }
        crate::storage_manager::SupervisorInvocationError::WorkerChannelIo(error)
            if error.kind() == io::ErrorKind::InvalidData =>
        {
            GatewayAbortReason::ResourceLimit
        }
        crate::storage_manager::SupervisorInvocationError::WorkerCgroupIo(_) => {
            GatewayAbortReason::ResourceLimit
        }
        crate::storage_manager::SupervisorInvocationError::WorkerChannelIo(_)
        | crate::storage_manager::SupervisorInvocationError::WorkerProcessIo(_)
        | crate::storage_manager::SupervisorInvocationError::WorkerHandlerPanicked
        | crate::storage_manager::SupervisorInvocationError::WorkerChannelsActive
        | crate::storage_manager::SupervisorInvocationError::WorkerExitNotObserved
        | crate::storage_manager::SupervisorInvocationError::WorkerExitObservationActive
        | crate::storage_manager::SupervisorInvocationError::Closed
        | crate::storage_manager::SupervisorInvocationError::Supervisor(_) => {
            GatewayAbortReason::InternalError
        }
    }
}

fn gateway_abort_reason_code(reason: GatewayAbortReason) -> &'static str {
    match reason {
        GatewayAbortReason::QueryError => "query_error",
        GatewayAbortReason::WorkerFailure => "worker_failure",
        GatewayAbortReason::Cancelled => "cancelled",
        GatewayAbortReason::Deadline => "deadline",
        GatewayAbortReason::ResourceLimit => "resource_limit",
        GatewayAbortReason::InternalError => "internal_error",
        GatewayAbortReason::Conflict => "conflict",
    }
}

#[cfg(unix)]
impl std::fmt::Display for GatewayServiceListenerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "gateway service listener failed: {self:?}")
    }
}

#[cfg(unix)]
impl std::error::Error for GatewayServiceListenerError {}

#[cfg(unix)]
pub fn bind_gateway_service_socket(socket_path: impl AsRef<Path>) -> io::Result<UnixListener> {
    bind_gateway_service_socket_with_mode(socket_path, 0o600)
}

#[cfg(unix)]
pub fn bind_gateway_service_socket_with_mode(
    socket_path: impl AsRef<Path>,
    mode: u32,
) -> io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let socket_path = socket_path.as_ref();
    if !matches!(mode, 0o600 | 0o660) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gateway service socket mode must be 0600 or 0660",
        ));
    }
    let listener = UnixListener::bind(socket_path)?;
    if let Err(error) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(mode))
    {
        drop(listener);
        let _ = std::fs::remove_file(socket_path);
        return Err(error);
    }
    Ok(listener)
}

/// Accept bounded per-client Unix streams from the configured gateway UID.
/// The START callback owns trusted scheduling and event emission for that
/// invocation and receives the service's current StorageManager for durable
/// outcome confirmation; status/cancel control remains available through other
/// sessions.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn serve_gateway_service_listener<'db, F>(
    listener: UnixListener,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    runtime: GatewayServiceRuntimeConfig,
    shutdown: Arc<AtomicBool>,
    on_started: F,
) -> Result<(), GatewayServiceListenerError>
where
    F: Fn(
            &StorageManager<'db>,
            u64,
            &mut UnixStream,
            crate::storage_manager::SupervisorInvocation<'db>,
            crate::supervisor::SealedSubmission,
            crate::executor_launcher::RunningExecutor,
        ) + Sync,
{
    if runtime.listener.max_connections == 0
        || runtime.listener.idle_timeout.is_zero()
        || runtime.listener.accept_poll_interval.is_zero()
        || runtime.listener.outcome_maintenance_interval.is_zero()
        || runtime.listener.statistics_maintenance_interval.is_zero()
        || runtime.listener.outcome_maintenance_batch == 0
        || runtime.listener.outcome_maintenance_batch > crate::outcome::MAX_OUTCOME_PRUNE_BATCH
        || runtime.admission.retention_period_us <= 0
    {
        return Err(GatewayServiceListenerError::InvalidConfig);
    }
    listener
        .set_nonblocking(true)
        .map_err(GatewayServiceListenerError::Io)?;
    let limiter = crate::gateway::GatewayConnectionLimiter::new(runtime.listener.max_connections)
        .map_err(|_| GatewayServiceListenerError::InvalidConfig)?;
    let mut next_outcome_maintenance = std::time::Instant::now();
    let mut next_statistics_maintenance =
        std::time::Instant::now() + runtime.listener.statistics_maintenance_interval;
    let mut statistics_after_table_id = None;
    let audit_jsonl_path = std::env::var_os("PRDB_AUDIT_JSONL_PATH").map(PathBuf::from);
    let mut next_audit_delivery = std::time::Instant::now();

    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        let mut accept_error = None;
        let mut staging_error = None;
        let mut outcome_maintenance_error = None;
        let mut statistics_maintenance_error = None;
        let mut interactive_transaction_reap_error = None;
        let mut storage_reopen_required = false;
        while !shutdown.load(Ordering::Acquire) {
            if manager.requires_reopen_after_commit_error() {
                storage_reopen_required = true;
                break;
            }
            if let Err(error) = staging.reap_expired(256) {
                staging_error = Some(error);
                break;
            }
            if std::time::Instant::now() >= next_outcome_maintenance {
                next_outcome_maintenance =
                    std::time::Instant::now() + runtime.listener.outcome_maintenance_interval;
                if let Some(now_us) = crate::credentials::now_unix_micros()
                    && let Err(error) = manager
                        .prune_expired_outcomes(now_us, runtime.listener.outcome_maintenance_batch)
                {
                    outcome_maintenance_error = Some(error);
                    break;
                }
                if let Some(now_us) = crate::credentials::now_unix_micros()
                    && let Err(error) = manager.reap_interactive_transactions(now_us, 256)
                {
                    interactive_transaction_reap_error = Some(error);
                    break;
                }
            }
            if std::time::Instant::now() >= next_statistics_maintenance {
                next_statistics_maintenance =
                    std::time::Instant::now() + runtime.listener.statistics_maintenance_interval;
                if let Err(error) =
                    run_statistics_maintenance_tick(manager, &mut statistics_after_table_id)
                {
                    statistics_maintenance_error = Some(error);
                    break;
                }
            }
            if let Some(path) = &audit_jsonl_path
                && std::time::Instant::now() >= next_audit_delivery
            {
                next_audit_delivery = std::time::Instant::now() + Duration::from_secs(1);
                // The durable AUDIT row remains the outbox on any sink error.
                // Retrying is best effort and must not alter a committed result.
                let _ = crate::audit_sink::deliver_jsonl_batch(manager.database(), path, 64);
            }
            match listener.accept() {
                Ok((mut stream, _peer)) => {
                    let Some(permit) = limiter.try_acquire() else {
                        continue;
                    };
                    let worker_manager = manager;
                    let worker_staging = staging;
                    let worker_started = &on_started;
                    let worker_runtime = &runtime;
                    workers.push(scope.spawn(move || {
                        let _permit = permit;
                        if crate::gateway::unix_peer_uid(&stream).ok()
                            != Some(worker_runtime.listener.expected_gateway_uid)
                        {
                            return;
                        }
                        if stream
                            .set_read_timeout(Some(worker_runtime.listener.idle_timeout))
                            .and_then(|()| {
                                stream.set_write_timeout(Some(worker_runtime.listener.idle_timeout))
                            })
                            .is_err()
                        {
                            return;
                        }
                        let mut session =
                            crate::client_protocol::ClientConnectionSession::default();
                        loop {
                            match serve_gateway_client_session_with_executor(
                                &mut stream,
                                worker_manager,
                                worker_staging,
                                &mut session,
                                worker_runtime.admission,
                                &worker_runtime.executor,
                            ) {
                                Ok(GatewayClientServiceEvent::Disconnected) => return,
                                Ok(GatewayClientServiceEvent::Started {
                                    request_id,
                                    invocation,
                                    submission,
                                    executor: Some(executor),
                                }) => {
                                    let Ok(owner) = session.staging_owner() else {
                                        return;
                                    };
                                    let invocation_id = submission.invocation_id();
                                    if finish_started_after_callback(
                                        worker_staging,
                                        owner,
                                        invocation_id,
                                        || {
                                            worker_started(
                                                worker_manager,
                                                request_id,
                                                &mut stream,
                                                invocation,
                                                submission,
                                                *executor,
                                            );
                                        },
                                    )
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                Ok(GatewayClientServiceEvent::Started { .. }) => return,
                                Err(_) => return,
                            }
                        }
                    }));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(runtime.listener.accept_poll_interval);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    accept_error = Some(error);
                    break;
                }
            }
            let mut index = 0;
            while index < workers.len() {
                if workers[index].is_finished() {
                    let worker = workers.swap_remove(index);
                    if worker.join().is_err() {
                        accept_error = Some(io::Error::other("gateway service worker panicked"));
                        break;
                    }
                } else {
                    index += 1;
                }
            }
            if accept_error.is_some() {
                break;
            }
        }
        storage_reopen_required |= manager.requires_reopen_after_commit_error();
        let mut worker_panicked = false;
        for worker in workers {
            worker_panicked |= worker.join().is_err();
        }
        if worker_panicked {
            Err(GatewayServiceListenerError::WorkerPanicked)
        } else if storage_reopen_required {
            Err(GatewayServiceListenerError::StorageReopenRequired)
        } else if let Some(error) = staging_error {
            Err(GatewayServiceListenerError::Staging(error))
        } else if let Some(error) = outcome_maintenance_error {
            Err(GatewayServiceListenerError::OutcomeMaintenance(error))
        } else if let Some(error) = interactive_transaction_reap_error {
            Err(GatewayServiceListenerError::InteractiveTransaction(error))
        } else if let Some(error) = statistics_maintenance_error {
            Err(GatewayServiceListenerError::StatisticsMaintenance(error))
        } else if let Some(error) = accept_error {
            Err(GatewayServiceListenerError::Io(error))
        } else {
            Ok(())
        }
    })
}

fn finish_started_after_callback(
    staging: &crate::supervisor::StagingStore,
    owner: crate::supervisor::StagingOwner,
    invocation_id: [u8; 16],
    callback: impl FnOnce(),
) -> Result<(), crate::supervisor::StagingError> {
    callback();
    staging.finish_started(owner, invocation_id)
}

/// Own the StorageInstance/StorageManager lifecycle for a gateway service.
/// `bind_listener` must return a fresh private listener each time it is called;
/// the previous listener has been dropped before a reopen cycle reaches it.
/// The START callback receives the manager for the currently validated
/// database instance, including after a reopen.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn run_gateway_service_with_recovery<B, F>(
    mut instance: crate::bootstrap::StorageInstance,
    storage_config: crate::storage_manager::StorageManagerConfig,
    staging: &crate::supervisor::StagingStore,
    runtime: GatewayServiceRuntimeConfig,
    shutdown: Arc<AtomicBool>,
    mut bind_listener: B,
    on_started: F,
) -> Result<crate::bootstrap::StorageInstance, GatewayServiceRecoveryError>
where
    B: FnMut() -> io::Result<UnixListener>,
    F: for<'db> Fn(
            &StorageManager<'db>,
            u64,
            &mut UnixStream,
            crate::storage_manager::SupervisorInvocation<'db>,
            crate::supervisor::SealedSubmission,
            crate::executor_launcher::RunningExecutor,
        ) + Sync,
{
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Ok(instance);
        }
        let listener = bind_listener().map_err(GatewayServiceRecoveryError::Bind)?;
        let (listener_result, requires_reopen) = {
            let manager = instance
                .storage_manager(storage_config)
                .map_err(GatewayServiceRecoveryError::Manager)?;
            let result = serve_gateway_service_listener(
                listener,
                &manager,
                staging,
                runtime.clone(),
                Arc::clone(&shutdown),
                &on_started,
            );
            (result, manager.requires_reopen_after_commit_error())
        };

        if requires_reopen {
            instance = instance
                .reopen()
                .map_err(GatewayServiceRecoveryError::Bootstrap)?;
            return match listener_result {
                Ok(()) if shutdown.load(Ordering::Acquire) => Ok(instance),
                Ok(()) | Err(GatewayServiceListenerError::StorageReopenRequired) => {
                    continue;
                }
                Err(error) => Err(GatewayServiceRecoveryError::Listener(error)),
            };
        }
        match listener_result {
            Ok(()) => return Ok(instance),
            Err(error) => return Err(GatewayServiceRecoveryError::Listener(error)),
        }
    }
}

/// Observe one executor while relaying its provisional result bytes to the
/// gateway service stream. This emits only data events; the caller must send a
/// terminal event after the storage-owned transaction decision is confirmed.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn observe_executor_and_relay_results(
    executor: &mut crate::executor_launcher::RunningExecutor,
    invocation: &crate::storage_manager::SupervisorInvocation<'_>,
    service: &mut UnixStream,
    start_request_id: u64,
) -> Result<std::process::ExitStatus, crate::storage_manager::SupervisorInvocationError> {
    observe_executor_and_relay_results_with_optimizer_planner_observer(
        executor,
        invocation,
        service,
        start_request_id,
        |_, _| {},
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[doc(hidden)]
pub fn observe_executor_and_relay_results_with_optimizer_planner_observer<O>(
    executor: &mut crate::executor_launcher::RunningExecutor,
    invocation: &crate::storage_manager::SupervisorInvocation<'_>,
    service: &mut UnixStream,
    start_request_id: u64,
    optimizer_planner_observer: O,
) -> Result<std::process::ExitStatus, crate::storage_manager::SupervisorInvocationError>
where
    O: Fn(u16, u64) + Send + Sync,
{
    executor.observe_exit_with_results_and_optimizer_planner_observer(
        invocation,
        |payload| write_gateway_result_data_event(service, start_request_id, payload),
        optimizer_planner_observer,
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn write_gateway_result_data_event(
    service: &mut impl Write,
    start_request_id: u64,
    payload: &[u8],
) -> io::Result<()> {
    let frame = IpcFrame {
        operation: Operation::GatewayResultData as u16,
        request_id: start_request_id,
        payload: payload.to_vec(),
    };
    crate::ipc::write_frame(service, &frame)
        .map_err(|error| io::Error::new(io::ErrorKind::BrokenPipe, error.to_string()))?;
    record_gateway_result_bytes(payload.len());
    Ok(())
}

/// Route one client operation over a provisioned gateway IPC connection.
/// HELLO establishes the per-client mode on this channel; all identity and
/// staging ownership remain server-derived.
pub fn dispatch_gateway_client_request<'db>(
    role: ServiceRole,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    session: &mut crate::client_protocol::ClientConnectionSession,
    request: &IpcFrame,
    admission: GatewayAdmissionConfig,
) -> Result<GatewayClientDispatch<'db>, GatewayRequestError> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        dispatch_gateway_client_request_inner(
            role, manager, staging, session, request, admission, None,
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        dispatch_gateway_client_request_inner(role, manager, staging, session, request, admission)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn dispatch_gateway_client_request_with_executor<'db>(
    role: ServiceRole,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    session: &mut crate::client_protocol::ClientConnectionSession,
    request: &IpcFrame,
    admission: GatewayAdmissionConfig,
    executor: &GatewayExecutorConfig,
) -> Result<GatewayClientDispatch<'db>, GatewayRequestError> {
    dispatch_gateway_client_request_inner(
        role,
        manager,
        staging,
        session,
        request,
        admission,
        Some(executor),
    )
}

fn dispatch_gateway_client_request_inner<'db>(
    role: ServiceRole,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    session: &mut crate::client_protocol::ClientConnectionSession,
    request: &IpcFrame,
    admission: GatewayAdmissionConfig,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))] executor: Option<
        &GatewayExecutorConfig,
    >,
) -> Result<GatewayClientDispatch<'db>, GatewayRequestError> {
    let operation =
        Operation::from_code(request.operation).map_err(GatewayRequestError::Dispatch)?;
    authorize_operation(role, operation).map_err(GatewayRequestError::Dispatch)?;
    let frame = |kind, payload| crate::client_protocol::ClientFrame {
        kind,
        request_id: request.request_id,
        response_sequence: 0,
        payload,
    };
    let response = match operation {
        Operation::OpenClientSession => {
            let (protocol_major, payload) = split_gateway_protocol_prefix(&request.payload)?;
            session
                .set_protocol_major(protocol_major)
                .map_err(GatewayRequestError::Client)?;
            session
                .handle_handshake_request(manager, frame(1, payload.to_vec()))
                .map_err(GatewayRequestError::Client)?
        }
        Operation::PingClientSession => {
            let (_protocol_major, payload) = split_gateway_protocol_prefix(&request.payload)?;
            session
                .handle_handshake_request(manager, frame(11, payload.to_vec()))
                .map_err(GatewayRequestError::Client)?
        }
        Operation::InteractiveTransaction => {
            let (&kind, payload) = request
                .payload
                .split_first()
                .ok_or(GatewayRequestError::InvalidPayload)?;
            if !(13..=18).contains(&kind) {
                return Err(GatewayRequestError::InvalidPayload);
            }
            session
                .handle_v2_transaction_request(
                    manager,
                    frame(u16::from(kind), payload.to_vec()),
                    admission
                        .retention_deadline_us()
                        .map_err(|_| GatewayRequestError::ClockUnavailable)?,
                )
                .map_err(GatewayRequestError::Client)?
        }
        Operation::AuthenticateSession => {
            let (_protocol_major, payload) = split_gateway_protocol_prefix(&request.payload)?;
            session
                .handle_handshake_request(manager, frame(2, payload.to_vec()))
                .map_err(GatewayRequestError::Client)?
        }
        Operation::PrepareSubmission => session
            .handle_prepare_request(manager, staging, frame(3, request.payload.clone()))
            .map_err(GatewayRequestError::Client)?,
        Operation::UploadSubmissionChunk => {
            let (&kind, payload) = request
                .payload
                .split_first()
                .ok_or(GatewayRequestError::InvalidPayload)?;
            if !matches!(kind, 4 | 5 | 12 | 17 | 19 | 20 | 21) {
                return Err(GatewayRequestError::InvalidPayload);
            }
            session
                .handle_upload_request(manager, staging, frame(u16::from(kind), payload.to_vec()))
                .map_err(GatewayRequestError::Client)?
        }
        Operation::SealSubmission => session
            .handle_seal_request(manager, staging, frame(6, request.payload.clone()))
            .map_err(GatewayRequestError::Client)?,
        Operation::StartSubmission => {
            let start_payload = crate::client_protocol::decode_client_start_for_protocol(
                &request.payload,
                session.protocol_major(),
            )
            .map_err(|error| {
                GatewayRequestError::Client(
                    crate::client_protocol::ClientSessionError::InvalidControlPayload(error),
                )
            })?;
            let invocation_id = start_payload.invocation_id;
            let owner = session
                .staging_owner()
                .map_err(GatewayRequestError::Client)?;
            let interactive_identity = staging
                .interactive_package_identity(owner, invocation_id)
                .map_err(GatewayRequestError::Staging)?;
            if interactive_identity.is_some() {
                return Err(GatewayRequestError::InvalidPayload);
            }
            if start_payload.actor.is_some() {
                return Err(GatewayRequestError::InvalidPayload);
            }
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            if let Some(executor) = executor {
                let (response, invocation, worker) = session
                    .handle_start_request_with_executor(
                        manager,
                        staging,
                        frame(7, request.payload.clone()),
                        admission,
                        executor,
                    )
                    .map_err(|error| {
                        eprintln!("prdb-supervisor: start submission failed: {error:?}");
                        GatewayRequestError::Start(error)
                    })?;
                let submission = staging
                    .started_submission(
                        session
                            .staging_owner()
                            .map_err(GatewayRequestError::Client)?,
                        invocation_id,
                    )
                    .map_err(GatewayRequestError::Staging)?;
                return Ok(GatewayClientDispatch::Started {
                    response: IpcFrame {
                        operation: request.operation,
                        request_id: response.request_id,
                        payload: response.payload,
                    },
                    invocation,
                    submission,
                    executor: Some(Box::new(worker)),
                });
            }
            let (response, invocation) = session
                .handle_start_request(
                    manager,
                    staging,
                    frame(7, request.payload.clone()),
                    admission
                        .retention_deadline_us()
                        .map_err(|_| GatewayRequestError::ClockUnavailable)?,
                    admission.max_rows,
                    admission.max_bytes,
                )
                .map_err(GatewayRequestError::Start)?;
            let submission = staging
                .started_submission(
                    session
                        .staging_owner()
                        .map_err(GatewayRequestError::Client)?,
                    invocation_id,
                )
                .map_err(GatewayRequestError::Staging)?;
            return Ok(GatewayClientDispatch::Started {
                response: IpcFrame {
                    operation: request.operation,
                    request_id: response.request_id,
                    payload: response.payload,
                },
                invocation,
                submission,
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                executor: None,
            });
        }
        Operation::ClientGetInvocationStatus => session
            .handle_status_request(manager, staging, frame(8, request.payload.clone()))
            .map_err(GatewayRequestError::Client)?,
        Operation::ClientCancelInvocation => session
            .handle_cancel_prepared_request(manager, staging, frame(9, request.payload.clone()))
            .map_err(GatewayRequestError::Client)?,
        Operation::SubmitAdministrativeOperation => session
            .handle_admin_request_with_staging(
                manager,
                Some(staging),
                frame(10, request.payload.clone()),
                admission
                    .retention_deadline_us()
                    .map_err(|_| GatewayRequestError::ClockUnavailable)?,
            )
            .map_err(GatewayRequestError::Client)?,
        _ => return Err(GatewayRequestError::InvalidPayload),
    };
    Ok(GatewayClientDispatch::Response(IpcFrame {
        operation: request.operation,
        request_id: response.request_id,
        payload: response.payload,
    }))
}

/// Serve one gateway IPC stream bound to one client session. A clean close or
/// protocol failure discards unstarted staging and requests cancellation of
/// started work. START returns its trusted launch event to the caller after
/// the acknowledgement is written; the caller may resume this function after
/// that invocation reaches a terminal state.
pub fn serve_gateway_client_session<'db, S: Read + Write>(
    stream: &mut S,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    session: &mut crate::client_protocol::ClientConnectionSession,
    admission: GatewayAdmissionConfig,
) -> Result<GatewayClientServiceEvent<'db>, SupervisorConnectionError> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        serve_gateway_client_session_inner(stream, manager, staging, session, admission, None)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        serve_gateway_client_session_inner(stream, manager, staging, session, admission)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn serve_gateway_client_session_with_executor<'db, S: Read + Write>(
    stream: &mut S,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    session: &mut crate::client_protocol::ClientConnectionSession,
    admission: GatewayAdmissionConfig,
    executor: &GatewayExecutorConfig,
) -> Result<GatewayClientServiceEvent<'db>, SupervisorConnectionError> {
    serve_gateway_client_session_inner(stream, manager, staging, session, admission, Some(executor))
}

fn serve_gateway_client_session_inner<'db, S: Read + Write>(
    stream: &mut S,
    manager: &StorageManager<'db>,
    staging: &crate::supervisor::StagingStore,
    session: &mut crate::client_protocol::ClientConnectionSession,
    admission: GatewayAdmissionConfig,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))] executor: Option<
        &GatewayExecutorConfig,
    >,
) -> Result<GatewayClientServiceEvent<'db>, SupervisorConnectionError> {
    loop {
        let request = match crate::ipc::read_frame(stream) {
            Ok(Some(request)) => request,
            Ok(None) => {
                close_gateway_client_session(manager, staging, session)?;
                return Ok(GatewayClientServiceEvent::Disconnected);
            }
            Err(error) => {
                let cleanup = close_gateway_client_session(manager, staging, session);
                cleanup?;
                return Err(SupervisorConnectionError::Frame(error));
            }
        };
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(executor) = executor
            && is_interactive_start_request(&request)
        {
            let interactive = (|| {
                let invocation_id = crate::client_protocol::decode_client_start_for_protocol(
                    &request.payload,
                    session.protocol_major(),
                )
                .map(|start| start.invocation_id)
                .map_err(|_| GatewayRequestError::InvalidPayload)?;
                let owner = session
                    .staging_owner()
                    .map_err(GatewayRequestError::Client)?;
                let Some(identity) = staging
                    .interactive_package_identity(owner, invocation_id)
                    .map_err(GatewayRequestError::Staging)?
                else {
                    return Ok(None);
                };
                let client_frame = crate::client_protocol::ClientFrame {
                    kind: 7,
                    request_id: request.request_id,
                    response_sequence: 0,
                    payload: request.payload.clone(),
                };
                let credentials = session
                    .validate_interactive_start_request(manager, &client_frame, identity.binding)
                    .map_err(GatewayRequestError::Client)?;
                Ok(Some((invocation_id, owner, identity, credentials)))
            })();
            match interactive {
                Ok(Some((invocation_id, owner, identity, credentials))) => {
                    let response = IpcFrame {
                        operation: request.operation,
                        request_id: request.request_id,
                        payload: b"{\"state\":\"accepted\"}".to_vec(),
                    };
                    crate::ipc::write_frame(stream, &response)
                        .map_err(SupervisorConnectionError::Frame)?;
                    let execution = execute_interactive_package_service(
                        manager,
                        staging,
                        executor,
                        stream,
                        request.request_id,
                        InteractivePackageStart {
                            invocation_id,
                            owner,
                            identity,
                            token_id: credentials.controller_token_id,
                            token_secret: credentials.controller_token_secret,
                            actor: credentials.actor,
                        },
                    );
                    if let Err(error) = execution {
                        close_gateway_client_session(manager, staging, session)?;
                        return Err(error);
                    }
                    continue;
                }
                Ok(None) => (),
                Err(error) => {
                    let error_response = IpcFrame {
                        operation: Operation::GatewayClientError as u16,
                        request_id: request.request_id,
                        payload: sanitized_gateway_error_payload(&error),
                    };
                    let write_result = crate::ipc::write_frame(stream, &error_response);
                    close_gateway_client_session(manager, staging, session)?;
                    write_result.map_err(SupervisorConnectionError::Frame)?;
                    return Err(SupervisorConnectionError::Gateway(error));
                }
            }
        }
        let dispatched = match dispatch_gateway_client_request_inner(
            ServiceRole::Gateway,
            manager,
            staging,
            session,
            &request,
            admission,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            executor,
        ) {
            Ok(dispatched) => dispatched,
            Err(error) => {
                let error_response = IpcFrame {
                    operation: Operation::GatewayClientError as u16,
                    request_id: request.request_id,
                    payload: sanitized_gateway_error_payload(&error),
                };
                let write_result = crate::ipc::write_frame(stream, &error_response);
                close_gateway_client_session(manager, staging, session)?;
                write_result.map_err(SupervisorConnectionError::Frame)?;
                return Err(SupervisorConnectionError::Gateway(error));
            }
        };
        match dispatched {
            GatewayClientDispatch::Response(mut response) => {
                let sensitive =
                    response.operation == Operation::SubmitAdministrativeOperation as u16;
                let write_result = crate::ipc::write_frame(stream, &response);
                if sensitive {
                    response.payload.zeroize();
                }
                if let Err(error) = write_result {
                    close_gateway_client_session(manager, staging, session)?;
                    return Err(SupervisorConnectionError::Frame(error));
                }
            }
            GatewayClientDispatch::Started {
                response,
                invocation,
                submission,
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                executor,
            } => {
                if let Err(error) = crate::ipc::write_frame(stream, &response) {
                    close_gateway_client_session(manager, staging, session)?;
                    return Err(SupervisorConnectionError::Frame(error));
                }
                return Ok(GatewayClientServiceEvent::Started {
                    request_id: response.request_id,
                    invocation,
                    submission,
                    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                    executor,
                });
            }
        }
    }
}

fn sanitized_gateway_error_payload(error: &GatewayRequestError) -> Vec<u8> {
    use crate::client_protocol::ClientSessionError;
    let code = match error {
        GatewayRequestError::InvalidPayload => {
            crate::gateway::GatewayClientErrorCode::InvalidRequest
        }
        GatewayRequestError::ClockUnavailable => {
            crate::gateway::GatewayClientErrorCode::Unavailable
        }
        GatewayRequestError::Dispatch(DispatchError::OperationNotAllowed { .. }) => {
            crate::gateway::GatewayClientErrorCode::InvalidState
        }
        GatewayRequestError::Dispatch(DispatchError::UnknownOperation(_)) => {
            crate::gateway::GatewayClientErrorCode::InvalidRequest
        }
        GatewayRequestError::Client(ClientSessionError::AuthenticationRequired) => {
            crate::gateway::GatewayClientErrorCode::Unauthenticated
        }
        GatewayRequestError::Client(
            ClientSessionError::WrongMode
            | ClientSessionError::InvalidHello
            | ClientSessionError::HelloAlreadyAccepted
            | ClientSessionError::AuthenticationOutOfOrder
            | ClientSessionError::AlreadyAuthenticated,
        ) => crate::gateway::GatewayClientErrorCode::InvalidState,
        GatewayRequestError::Client(
            ClientSessionError::InvalidControlPayload(_) | ClientSessionError::UnsupportedRequest,
        ) => crate::gateway::GatewayClientErrorCode::InvalidRequest,
        GatewayRequestError::Client(ClientSessionError::ResourceLimit) => {
            crate::gateway::GatewayClientErrorCode::ResourceLimit
        }
        GatewayRequestError::Client(_)
        | GatewayRequestError::Start(_)
        | GatewayRequestError::Staging(_) => crate::gateway::GatewayClientErrorCode::Unavailable,
    };
    code.payload().to_vec()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn is_interactive_start_request(request: &IpcFrame) -> bool {
    Operation::from_code(request.operation) == Ok(Operation::StartSubmission)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn execute_interactive_package_service<W: Read + Write>(
    manager: &StorageManager<'_>,
    staging: &crate::supervisor::StagingStore,
    executor_config: &GatewayExecutorConfig,
    stream: &mut W,
    request_id: u64,
    start: InteractivePackageStart,
) -> Result<(), SupervisorConnectionError> {
    let InteractivePackageStart {
        invocation_id,
        owner,
        identity,
        token_id,
        token_secret,
        actor,
    } = start;
    let (requested_scope, requested_scope_valid) =
        match crate::submission_scope::decode_requested_scope_v1(&identity.requested_scope) {
            Ok(scope) => (scope, true),
            Err(_) => (std::collections::HashSet::new(), false),
        };
    let execution = manager.execute_interactive_package_with_supervisor(
        crate::storage_manager::InteractivePackageRequest {
            token_id,
            token_secret: &token_secret,
            transaction_id: identity.binding.transaction_id,
            package_id: identity.binding.package_id,
            package_digest: identity.package_digest,
            requested_scope,
            actor: actor.as_ref().map(|actor| {
                crate::storage_manager::InteractivePackageActorProof {
                    expected_name: &actor.expected_name,
                    token_id: actor.token_id,
                    token_secret: &actor.token_secret,
                }
            }),
        },
        |invocation| {
            if !requested_scope_valid {
                return Err("invalid requested scope");
            }
            let (_, mut worker) = crate::executor_launcher::start_and_launch_executor_selected(
                staging,
                owner,
                invocation_id,
                &executor_config.cgroup_parent,
                |metadata| executor_config.clamp_resource_limits(&metadata.workload_profile),
                &executor_config.launch,
                |_| Ok::<(), &'static str>(()),
            )
            .map_err(|_| "executor launch failed")?;
            let status = worker
                .observe_exit_with_results(invocation, |payload| {
                    write_gateway_result_data_event(stream, request_id, payload)
                })
                .map_err(|_| "executor observation failed")?;
            if status.success() {
                Ok(())
            } else {
                Err("executor exited unsuccessfully")
            }
        },
    );
    let state = if execution.is_ok() {
        "completed"
    } else {
        "failed"
    };
    let transaction_id = identity
        .binding
        .transaction_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let package_id = identity
        .binding
        .package_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let payload = format!(
        "{{\"transaction_id\":\"{transaction_id}\",\"package_id\":\"{package_id}\",\"state\":\"{state}\",\"result_lost\":false}}"
    );
    let terminal_result = crate::ipc::write_frame(
        stream,
        &IpcFrame {
            operation: Operation::GatewayTerminal as u16,
            request_id,
            payload: payload.into_bytes(),
        },
    );
    if execution.is_ok() && terminal_result.is_err() {
        let _ = manager.mark_interactive_package_result_lost(
            token_id,
            &token_secret,
            identity.binding.transaction_id,
            identity.binding.package_id,
        );
    }
    let state = staging
        .status(owner, invocation_id)
        .map_err(SupervisorConnectionError::Staging)?;
    let cleanup = match state {
        crate::supervisor::SubmissionState::Started => staging
            .finish_started(owner, invocation_id)
            .map_err(SupervisorConnectionError::Staging),
        _ => {
            let _ = staging.close_connection(owner);
            Ok(())
        }
    };
    cleanup?;
    terminal_result.map_err(SupervisorConnectionError::Frame)
}

fn close_gateway_client_session(
    manager: &StorageManager<'_>,
    staging: &crate::supervisor::StagingStore,
    session: &crate::client_protocol::ClientConnectionSession,
) -> Result<(), SupervisorConnectionError> {
    let owner = match session.staging_owner() {
        Ok(owner) => owner,
        Err(crate::client_protocol::ClientSessionError::AuthenticationRequired)
        | Err(crate::client_protocol::ClientSessionError::WrongMode) => return Ok(()),
        Err(error) => {
            return Err(SupervisorConnectionError::Gateway(
                GatewayRequestError::Client(error),
            ));
        }
    };
    let closed = staging
        .close_connection(owner)
        .map_err(SupervisorConnectionError::Staging)?;
    if let crate::supervisor::ConnectionClose::CancelStarted(invocation_ids) = closed {
        let now_us = crate::credentials::now_unix_micros().ok_or(
            SupervisorConnectionError::Transaction(TransactionError::ClockUnavailable),
        )?;
        for invocation_id in invocation_ids {
            manager
                .cancel_owned_invocation(owner.principal_id(), invocation_id, now_us)
                .map_err(SupervisorConnectionError::Status)?;
        }
    }
    Ok(())
}

impl std::fmt::Display for SupervisorRequestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "supervisor request failed: {self:?}")
    }
}

impl std::error::Error for SupervisorRequestError {}

impl From<TransactionError> for SupervisorRequestError {
    fn from(error: TransactionError) -> Self {
        Self::Transaction(error)
    }
}

/// Handle supervisor status or administrative cancellation with an actor
/// bound by trusted channel setup, never read from request payloads.
pub fn dispatch_supervisor_control_request(
    role: ServiceRole,
    manager: &StorageManager<'_>,
    authenticated_principal_id: [u8; 16],
    request: &IpcFrame,
) -> Result<IpcFrame, SupervisorRequestError> {
    let operation =
        Operation::from_code(request.operation).map_err(SupervisorRequestError::Dispatch)?;
    authorize_operation(role, operation).map_err(SupervisorRequestError::Dispatch)?;
    let invocation_header_bytes = SUPERVISOR_INVOCATION_CONTROL_REQUEST_HEADER_BYTES as usize;
    let payload = match operation {
        Operation::SupervisorGetInvocationStatus
            if request.payload.len() == invocation_header_bytes =>
        {
            let invocation_id =
                generated::decode_supervisor_invocation_control_request(&request.payload)
                    .ok_or(SupervisorRequestError::InvalidPayload)?;
            let now_us = crate::credentials::now_unix_micros().ok_or(
                SupervisorRequestError::Transaction(TransactionError::ClockUnavailable),
            )?;
            let snapshot = manager
                .get_invocation_status(invocation_id, authenticated_principal_id, now_us)
                .map_err(SupervisorRequestError::Status)?;
            encode_supervisor_status(snapshot.as_ref())?
        }
        Operation::SupervisorCancelInvocation
            if request.payload.len() == SUPERVISOR_ADMIN_CANCEL_REQUEST_HEADER_BYTES as usize =>
        {
            let (invocation_id, reason_code) =
                generated::decode_supervisor_admin_cancel_request(&request.payload)
                    .ok_or(SupervisorRequestError::InvalidPayload)?;
            let now_us = crate::credentials::now_unix_micros().ok_or(
                SupervisorRequestError::Transaction(TransactionError::ClockUnavailable),
            )?;
            let mut event_id = [0; 16];
            getrandom::fill(&mut event_id).map_err(|_| {
                SupervisorRequestError::Transaction(TransactionError::RandomnessUnavailable)
            })?;
            if event_id == [0; 16] {
                return Err(SupervisorRequestError::Transaction(
                    TransactionError::RandomnessUnavailable,
                ));
            }
            let event = AuditEvent {
                event_id,
                actor_id: Some(authenticated_principal_id),
                correlation_id: invocation_id,
                occurred_at_us: now_us,
                action: AuditAction::AdministrativeCancellation,
                result: AuditResult::Denied,
                target_ids: vec![invocation_id],
            };
            let result = manager
                .cancel_invocation(
                    authenticated_principal_id,
                    invocation_id,
                    reason_code,
                    now_us,
                    event,
                )
                .map_err(SupervisorRequestError::Cancellation)?;
            encode_cancellation_result(result)
        }
        _ => return Err(SupervisorRequestError::InvalidPayload),
    };
    Ok(IpcFrame {
        operation: request.operation,
        request_id: request.request_id,
        payload,
    })
}

/// Dispatch owner-scoped client status/cancel operations on a trusted
/// gateway-service channel. The principal is bound by channel setup and is
/// never accepted from the IPC payload.
pub fn dispatch_client_control_request(
    role: ServiceRole,
    manager: &StorageManager<'_>,
    authenticated_principal_id: [u8; 16],
    request: &IpcFrame,
) -> Result<IpcFrame, SupervisorRequestError> {
    let operation =
        Operation::from_code(request.operation).map_err(SupervisorRequestError::Dispatch)?;
    authorize_operation(role, operation).map_err(SupervisorRequestError::Dispatch)?;
    if !matches!(
        operation,
        Operation::ClientGetInvocationStatus | Operation::ClientCancelInvocation
    ) {
        return Err(SupervisorRequestError::InvalidPayload);
    }
    let invocation_id = generated::decode_supervisor_invocation_control_request(&request.payload)
        .ok_or(SupervisorRequestError::InvalidPayload)?;
    let now_us = crate::credentials::now_unix_micros().ok_or(
        SupervisorRequestError::Transaction(TransactionError::ClockUnavailable),
    )?;
    let payload = match operation {
        Operation::ClientGetInvocationStatus => {
            let snapshot = manager
                .get_invocation_status(invocation_id, authenticated_principal_id, now_us)
                .map_err(SupervisorRequestError::Status)?;
            encode_supervisor_status(snapshot.as_ref())?
        }
        Operation::ClientCancelInvocation => {
            let result = manager
                .cancel_owned_invocation(authenticated_principal_id, invocation_id, now_us)
                .map_err(SupervisorRequestError::Status)?;
            encode_owner_cancellation_result(result)
        }
        _ => unreachable!("operation was checked above"),
    };
    Ok(IpcFrame {
        operation: request.operation,
        request_id: request.request_id,
        payload,
    })
}

fn encode_owner_cancellation_result(result: OwnerCancellationResult) -> Vec<u8> {
    match result {
        OwnerCancellationResult::Accepted => {
            encode_cancellation_result(AdministrativeCancellationResult::Accepted)
        }
        OwnerCancellationResult::TooLate => {
            encode_cancellation_result(AdministrativeCancellationResult::TooLate)
        }
        OwnerCancellationResult::Terminal(outcome) => {
            encode_cancellation_result(AdministrativeCancellationResult::Terminal(outcome))
        }
        OwnerCancellationResult::Unknown => {
            encode_cancellation_result(AdministrativeCancellationResult::Unknown)
        }
    }
}

fn encode_cancellation_result(result: AdministrativeCancellationResult) -> Vec<u8> {
    match result {
        AdministrativeCancellationResult::Accepted => {
            generated::encode_supervisor_cancel_result_simple(0).to_vec()
        }
        AdministrativeCancellationResult::TooLate => {
            generated::encode_supervisor_cancel_result_simple(1).to_vec()
        }
        AdministrativeCancellationResult::Terminal(outcome) => {
            let outcome_status = match outcome.status {
                OutcomeStatus::Committed => 1,
                OutcomeStatus::Aborted => 2,
            };
            generated::encode_supervisor_cancel_result_terminal(
                2,
                outcome_status,
                outcome.commit_sequence,
                outcome.retention_deadline_us,
            )
            .to_vec()
        }
        AdministrativeCancellationResult::Unknown => {
            generated::encode_supervisor_cancel_result_simple(3).to_vec()
        }
    }
}

fn encode_supervisor_status(
    snapshot: Option<&crate::storage_manager::InvocationStatusSnapshot>,
) -> Result<Vec<u8>, SupervisorRequestError> {
    let Some(snapshot) = snapshot else {
        return Ok(generated::encode_supervisor_status_unknown_response(0).to_vec());
    };
    match &snapshot.status {
        InvocationStatus::Active {
            started_at_us,
            deadline_at_us,
            cancellation_requested,
        } => Ok(encode_active_status(
            1,
            snapshot.observed_at_us,
            *started_at_us,
            *deadline_at_us,
            *cancellation_requested,
        )),
        InvocationStatus::Committing {
            started_at_us,
            deadline_at_us,
            cancellation_requested,
        } => Ok(encode_active_status(
            2,
            snapshot.observed_at_us,
            *started_at_us,
            *deadline_at_us,
            *cancellation_requested,
        )),
        InvocationStatus::Terminal(outcome) => {
            let status = match outcome.status {
                OutcomeStatus::Committed => 3,
                OutcomeStatus::Aborted => 4,
            };
            Ok(generated::encode_supervisor_status_terminal_response(
                status,
                snapshot.observed_at_us,
                outcome.commit_sequence,
                outcome.retention_deadline_us,
            )
            .to_vec())
        }
    }
}

fn encode_active_status(
    status: u8,
    observed_at_us: i64,
    started_at_us: i64,
    deadline_at_us: Option<i64>,
    cancellation_requested: bool,
) -> Vec<u8> {
    if let Some(deadline_at_us) = deadline_at_us {
        generated::encode_supervisor_status_active_with_deadline_response(
            status,
            observed_at_us,
            started_at_us,
            1,
            deadline_at_us,
            u8::from(cancellation_requested),
        )
        .to_vec()
    } else {
        generated::encode_supervisor_status_active_no_deadline_response(
            status,
            observed_at_us,
            started_at_us,
            0,
            u8::from(cancellation_requested),
        )
        .to_vec()
    }
}

#[cfg(test)]
mod status_wire_tests {
    use super::{
        encode_abort_response, encode_finalize_response, encode_supervisor_status,
        valid_terminal_request,
    };
    use crate::outcome::{InvocationOutcome, OutcomeStatus};
    use crate::storage_manager::{
        InvocationStatus, InvocationStatusConsistency, InvocationStatusSnapshot,
    };

    #[cfg(unix)]
    #[test]
    fn gateway_service_socket_modes_are_limited_to_private_or_group_access() {
        use std::os::unix::fs::PermissionsExt;

        let directory = std::env::temp_dir().join(format!(
            "prdb-socket-mode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time")
                .as_nanos()
        ));
        std::fs::create_dir(&directory).expect("create temp directory");
        let private_path = directory.join("private.sock");
        let group_path = directory.join("group.sock");
        let invalid_path = directory.join("invalid.sock");
        let _private = super::bind_gateway_service_socket(&private_path).expect("private socket");
        let _group =
            super::bind_gateway_service_socket_with_mode(&group_path, 0o660).expect("group socket");
        assert_eq!(
            std::fs::symlink_metadata(&private_path)
                .expect("private socket metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(&group_path)
                .expect("group socket metadata")
                .permissions()
                .mode()
                & 0o777,
            0o660
        );
        let error = super::bind_gateway_service_socket_with_mode(&invalid_path, 0o666)
            .expect_err("world-accessible mode must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!invalid_path.exists());
        drop((_private, _group));
        std::fs::remove_file(private_path).expect("remove private socket");
        std::fs::remove_file(group_path).expect("remove group socket");
        std::fs::remove_dir(directory).expect("remove temp directory");
    }

    fn snapshot(observed_at_us: i64, status: InvocationStatus) -> InvocationStatusSnapshot {
        InvocationStatusSnapshot {
            observed_at_us,
            consistency: InvocationStatusConsistency::BestEffort,
            status,
        }
    }

    #[test]
    fn supervisor_status_variants_match_wire_bytes() {
        assert_eq!(encode_supervisor_status(None).unwrap(), [0, 1, 0]);

        let no_deadline = snapshot(
            1,
            InvocationStatus::Active {
                started_at_us: 2,
                deadline_at_us: None,
                cancellation_requested: false,
            },
        );
        assert_eq!(
            encode_supervisor_status(Some(&no_deadline)).unwrap(),
            [
                0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0
            ]
        );

        let with_deadline = snapshot(
            3,
            InvocationStatus::Committing {
                started_at_us: 4,
                deadline_at_us: Some(5),
                cancellation_requested: true,
            },
        );
        assert_eq!(
            encode_supervisor_status(Some(&with_deadline)).unwrap(),
            [
                0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0, 0, 0, 0, 5,
                1
            ]
        );

        let terminal = snapshot(
            6,
            InvocationStatus::Terminal(InvocationOutcome {
                status: OutcomeStatus::Committed,
                invocation_id: [0; 16],
                principal_id: [0; 16],
                commit_sequence: 7,
                retention_deadline_us: 8,
            }),
        );
        assert_eq!(
            encode_supervisor_status(Some(&terminal)).unwrap(),
            [
                0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 8
            ]
        );
    }

    #[test]
    fn supervisor_terminal_responses_match_wire_bytes() {
        assert_eq!(encode_abort_response(), [0, 1, 0]);
        assert_eq!(
            encode_finalize_response(0x0102_0304_0506_0708),
            [0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(super::valid_terminal_response(
            crate::ipc::Operation::FinalizeTransaction,
            &[0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        ));
        assert!(super::valid_terminal_response(
            crate::ipc::Operation::AbortTransaction,
            &[0, 1, 0]
        ));
        for payload in [
            &[][..],
            &[0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &[0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
        ] {
            assert!(!super::valid_terminal_response(
                crate::ipc::Operation::FinalizeTransaction,
                payload
            ));
        }
        for payload in [&[][..], &[0, 2, 0][..], &[0, 1, 1][..], &[0, 1, 0, 0][..]] {
            assert!(!super::valid_terminal_response(
                crate::ipc::Operation::AbortTransaction,
                payload
            ));
        }
    }

    #[test]
    fn supervisor_terminal_requests_require_exact_versioned_headers() {
        assert_eq!(
            super::encode_terminal_request(crate::ipc::Operation::FinalizeTransaction),
            Some(vec![0, 1])
        );
        assert_eq!(
            super::encode_terminal_request(crate::ipc::Operation::AbortTransaction),
            Some(vec![0, 1])
        );
        assert_eq!(
            super::encode_terminal_request(crate::ipc::Operation::SupervisorGetInvocationStatus),
            None
        );
        assert!(valid_terminal_request(
            crate::ipc::Operation::FinalizeTransaction,
            &[0, 1]
        ));
        assert!(valid_terminal_request(
            crate::ipc::Operation::AbortTransaction,
            &[0, 1]
        ));
        for payload in [&[][..], &[0, 2][..], &[0, 1, 0][..]] {
            assert!(!valid_terminal_request(
                crate::ipc::Operation::FinalizeTransaction,
                payload
            ));
            assert!(!valid_terminal_request(
                crate::ipc::Operation::AbortTransaction,
                payload
            ));
        }
    }
}

#[derive(Debug)]
pub enum SupervisorConnectionError {
    Frame(crate::ipc::FrameError),
    Request(SupervisorRequestError),
    Gateway(GatewayRequestError),
    Staging(crate::supervisor::StagingError),
    Status(InvocationStatusError),
    Transaction(TransactionError),
    Abort(TransactionError),
    RequestLimitExceeded,
    DuplicateRequestId,
    NoActiveInvocation,
}

/// Handle one request against the invocation bound out of band to this
/// supervisor channel. Only the trusted Supervisor role may finalize it.
pub fn dispatch_supervisor_request(
    role: ServiceRole,
    invocation: &mut Option<InvocationTransaction<'_>>,
    request: &IpcFrame,
) -> Result<IpcFrame, SupervisorRequestError> {
    let operation =
        Operation::from_code(request.operation).map_err(SupervisorRequestError::Dispatch)?;
    authorize_operation(role, operation).map_err(SupervisorRequestError::Dispatch)?;
    if !matches!(
        operation,
        Operation::FinalizeTransaction | Operation::AbortTransaction
    ) {
        return Err(SupervisorRequestError::Dispatch(
            DispatchError::OperationNotAllowed { role, operation },
        ));
    }
    if !valid_terminal_request(operation, &request.payload) {
        return Err(SupervisorRequestError::InvalidPayload);
    }
    let transaction = invocation
        .take()
        .ok_or(SupervisorRequestError::InvalidPayload)?;
    let (payload, transaction_error) = match operation {
        Operation::FinalizeTransaction => match transaction.commit() {
            Ok(sequence) => (encode_finalize_response(sequence), None),
            Err(error) => (Vec::new(), Some(error)),
        },
        Operation::AbortTransaction => {
            let mut transaction = transaction;
            match transaction.abort() {
                Ok(()) => (encode_abort_response(), None),
                Err(error) => (Vec::new(), Some(error)),
            }
        }
        _ => {
            return Err(SupervisorRequestError::Dispatch(
                DispatchError::OperationNotAllowed { role, operation },
            ));
        }
    };
    if let Some(error) = transaction_error {
        return Err(SupervisorRequestError::Transaction(error));
    }
    Ok(IpcFrame {
        operation: request.operation,
        request_id: request.request_id,
        payload,
    })
}

fn valid_terminal_request(operation: Operation, payload: &[u8]) -> bool {
    match operation {
        Operation::FinalizeTransaction => {
            generated::decode_supervisor_finalize_request(payload).is_some()
        }
        Operation::AbortTransaction => {
            generated::decode_supervisor_abort_request(payload).is_some()
        }
        _ => false,
    }
}

fn encode_terminal_request(operation: Operation) -> Option<Vec<u8>> {
    match operation {
        Operation::FinalizeTransaction => {
            Some(generated::encode_supervisor_finalize_request().to_vec())
        }
        Operation::AbortTransaction => Some(generated::encode_supervisor_abort_request().to_vec()),
        _ => None,
    }
}

fn valid_terminal_response(operation: Operation, payload: &[u8]) -> bool {
    match operation {
        Operation::FinalizeTransaction => generated::decode_supervisor_finalize_response(payload)
            .is_some_and(|(status, _)| status == 0),
        Operation::AbortTransaction => {
            generated::decode_supervisor_abort_response(payload).is_some_and(|status| status == 0)
        }
        _ => false,
    }
}

fn encode_finalize_response(commit_sequence: u64) -> Vec<u8> {
    generated::encode_supervisor_finalize_response(0, commit_sequence).to_vec()
}

fn encode_abort_response() -> Vec<u8> {
    generated::encode_supervisor_abort_response(0).to_vec()
}

/// Serve a trusted supervisor's single invocation channel. Losing the
/// supervisor before a final decision aborts the transaction. A successful
/// worker disconnect alone never commits.
pub fn serve_supervisor<S: Read + Write>(
    stream: &mut S,
    invocation: &mut Option<InvocationTransaction<'_>>,
) -> Result<(), SupervisorConnectionError> {
    let mut request_ids = std::collections::HashSet::new();
    loop {
        let request = match crate::ipc::read_frame(stream) {
            Ok(Some(request)) => request,
            Ok(None) => {
                abort_invocation(invocation)?;
                return Ok(());
            }
            Err(error) => {
                abort_invocation(invocation)?;
                return Err(SupervisorConnectionError::Frame(error));
            }
        };
        if request_ids.len() >= MAX_SUPERVISOR_REQUESTS_PER_CONNECTION {
            abort_invocation(invocation)?;
            return Err(SupervisorConnectionError::RequestLimitExceeded);
        }
        if !request_ids.insert(request.request_id) {
            abort_invocation(invocation)?;
            return Err(SupervisorConnectionError::DuplicateRequestId);
        }
        let response =
            match dispatch_supervisor_request(ServiceRole::Supervisor, invocation, &request) {
                Ok(response) => response,
                Err(error) => {
                    abort_invocation(invocation)?;
                    return Err(SupervisorConnectionError::Request(error));
                }
            };
        if let Err(error) = crate::ipc::write_frame(stream, &response) {
            abort_invocation(invocation)?;
            return Err(SupervisorConnectionError::Frame(error));
        }
        if invocation.is_none() {
            return Ok(());
        }
    }
}

/// Serve status and cancellation controls on a supervisor connection whose
/// authenticated actor is supplied by trusted channel setup.
pub fn serve_supervisor_control<S: Read + Write>(
    stream: &mut S,
    manager: &StorageManager<'_>,
    authenticated_principal_id: [u8; 16],
) -> Result<(), SupervisorConnectionError> {
    let mut request_ids = std::collections::HashSet::new();
    loop {
        let request = match crate::ipc::read_frame(stream) {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) => return Err(SupervisorConnectionError::Frame(error)),
        };
        if request_ids.len() >= MAX_SUPERVISOR_REQUESTS_PER_CONNECTION {
            return Err(SupervisorConnectionError::RequestLimitExceeded);
        }
        if !request_ids.insert(request.request_id) {
            return Err(SupervisorConnectionError::DuplicateRequestId);
        }
        let response = dispatch_supervisor_control_request(
            ServiceRole::Supervisor,
            manager,
            authenticated_principal_id,
            &request,
        )
        .map_err(SupervisorConnectionError::Request)?;
        crate::ipc::write_frame(stream, &response).map_err(SupervisorConnectionError::Frame)?;
    }
}

/// Serve the bounded gateway-to-storage status/cancel control channel. Role
/// and authenticated principal are supplied by trusted socket provisioning.
pub fn serve_client_control<S: Read + Write>(
    stream: &mut S,
    manager: &StorageManager<'_>,
    authenticated_principal_id: [u8; 16],
) -> Result<(), SupervisorConnectionError> {
    let mut request_ids = std::collections::HashSet::new();
    loop {
        let request = match crate::ipc::read_frame(stream) {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(error) => return Err(SupervisorConnectionError::Frame(error)),
        };
        if request_ids.len() >= MAX_SUPERVISOR_REQUESTS_PER_CONNECTION {
            return Err(SupervisorConnectionError::RequestLimitExceeded);
        }
        if !request_ids.insert(request.request_id) {
            return Err(SupervisorConnectionError::DuplicateRequestId);
        }
        let response = dispatch_client_control_request(
            ServiceRole::Gateway,
            manager,
            authenticated_principal_id,
            &request,
        )
        .map_err(SupervisorConnectionError::Request)?;
        crate::ipc::write_frame(stream, &response).map_err(SupervisorConnectionError::Frame)?;
    }
}

fn abort_invocation(
    invocation: &mut Option<InvocationTransaction<'_>>,
) -> Result<(), SupervisorConnectionError> {
    if let Some(mut transaction) = invocation.take() {
        transaction
            .abort()
            .map_err(SupervisorConnectionError::Abort)?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod worker_result_event_tests {
    use super::{
        finish_started_after_callback, gateway_result_bytes_relayed_total, saturating_add_counter,
        write_gateway_result_data_event,
    };
    use crate::ipc::{IpcFrame, Operation, read_frame};
    use std::io::Cursor;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn workload_profile_clamps_to_host_cgroup_ceiling() {
        let host_ceiling = crate::linux_sandbox::WorkerResourceLimits {
            cpu_quota_micros: 200_000,
            cpu_period_micros: 100_000,
            memory_max_bytes: 512 * 1024 * 1024,
            max_processes: 32,
        };
        let config = super::GatewayExecutorConfig {
            cgroup_parent: std::env::temp_dir(),
            resource_limits: host_ceiling,
            launch: crate::executor_launcher::ExecutorLaunchConfig {
                executor_path: std::env::current_exe().unwrap(),
                optimizer_path: std::env::current_exe().unwrap(),
                scratch_parent: std::env::temp_dir(),
                runtime_read_execute: Vec::new(),
                runtime_read_only: Vec::new(),
                spill_broker: None,
                max_total_result_bytes: crate::query_abi::MAX_TOTAL_RESULT_BYTES,
                max_sql_index_probe_candidates:
                    crate::query_abi::DEFAULT_SQL_INDEX_PROBE_CANDIDATES,
                cleanup_timeout: Duration::from_millis(10),
                prewarm_pool_size: 4,
            },
        };
        let small = crate::workload_profile::WorkloadProfileLimits::small_operational();
        assert_eq!(
            config.clamp_resource_limits(&small),
            small.worker_resource_limits()
        );
        let large = crate::workload_profile::WorkloadProfileLimits::large_analytical();
        assert_eq!(config.clamp_resource_limits(&large), host_ceiling);
    }

    #[test]
    fn outcome_retention_period_is_applied_from_each_request_time() {
        let before = crate::credentials::now_unix_micros().expect("clock");
        let config = super::GatewayAdmissionConfig {
            retention_period_us: 1_000_000,
            max_rows: 1,
            max_bytes: 1,
        };
        let deadline = config.retention_deadline_us().expect("retention deadline");
        assert!(deadline >= before + 1_000_000);
        assert!(deadline < before + 1_100_000);
        assert_eq!(
            super::GatewayAdmissionConfig {
                retention_period_us: 0,
                ..config
            }
            .retention_deadline_us(),
            Err(super::RetentionDeadlineError::InvalidPeriod)
        );
        assert_eq!(
            super::GatewayAdmissionConfig {
                retention_period_us: i64::MAX,
                ..config
            }
            .retention_deadline_us(),
            Ok(i64::MAX)
        );
    }

    #[test]
    fn started_callback_releases_reservation_before_same_session_resumes() {
        use crate::supervisor::{
            ChunkKind, PrepareSubmission, StagingLimits, StagingOwner, StagingStore, SubmissionKind,
        };
        use sha2::{Digest, Sha256};

        let staging = StagingStore::new(StagingLimits::default(), Arc::new(AcceptMetadata))
            .expect("staging store");
        let owner = StagingOwner::authenticated([3; 16], [4; 16]);
        let artifact = b"a";
        let parameters: &[u8] = b"";
        let reservation = staging
            .prepare(
                owner,
                PrepareSubmission {
                    submission_kind: SubmissionKind::NativeArtifact,
                    manifest_version: 1,
                    manifest: b"manifest".to_vec(),
                    artifact_bytes: artifact.len() as u64,
                    artifact_sha256: Sha256::digest(artifact).into(),
                    scope_version: 1,
                    requested_scope: {
                        let mut scope = b"PSC1\0\x01\x02\x02".to_vec();
                        scope.extend([1; 16]);
                        scope
                    },
                    parameter_bytes: 0,
                    parameter_sha256: Sha256::digest(parameters).into(),
                    sql_data_bytes: 0,
                    sql_data_sha256: Sha256::digest([]).into(),
                    copy_rows_bytes: 0,
                    copy_rows_sha256: Sha256::digest([]).into(),
                    deadline_ms: 1000,
                    workload_profile_id: crate::workload_profile::SMALL_OPERATIONAL_PROFILE_ID,
                    workload_profile:
                        crate::workload_profile::WorkloadProfileLimits::small_operational(),
                },
            )
            .expect("prepare");
        staging
            .upload_chunk(
                owner,
                reservation.invocation_id,
                ChunkKind::Artifact,
                0,
                artifact,
            )
            .expect("upload");
        staging
            .seal(owner, reservation.invocation_id)
            .expect("seal");
        staging
            .start_with(owner, reservation.invocation_id, |_| Ok::<_, ()>(()))
            .expect("start");

        finish_started_after_callback(&staging, owner, reservation.invocation_id, || {})
            .expect("finish");
        let next = staging
            .prepare(
                owner,
                PrepareSubmission {
                    submission_kind: SubmissionKind::NativeArtifact,
                    manifest_version: 1,
                    manifest: b"manifest".to_vec(),
                    artifact_bytes: artifact.len() as u64,
                    artifact_sha256: Sha256::digest(artifact).into(),
                    scope_version: 1,
                    requested_scope: {
                        let mut scope = b"PSC1\0\x01\x02\x02".to_vec();
                        scope.extend([1; 16]);
                        scope
                    },
                    parameter_bytes: 0,
                    parameter_sha256: Sha256::digest(parameters).into(),
                    sql_data_bytes: 0,
                    sql_data_sha256: Sha256::digest([]).into(),
                    copy_rows_bytes: 0,
                    copy_rows_sha256: Sha256::digest([]).into(),
                    deadline_ms: 1000,
                    workload_profile_id: crate::workload_profile::SMALL_OPERATIONAL_PROFILE_ID,
                    workload_profile:
                        crate::workload_profile::WorkloadProfileLimits::small_operational(),
                },
            )
            .expect("connection can prepare another invocation");
        assert_ne!(next.invocation_id, reservation.invocation_id);
    }

    #[test]
    fn result_relay_emits_only_correlated_gateway_data_events() {
        let before = gateway_result_bytes_relayed_total();
        let mut encoded = Cursor::new(Vec::new());
        write_gateway_result_data_event(&mut encoded, 17, b"provisional").unwrap();
        assert!(gateway_result_bytes_relayed_total() >= before.saturating_add(11));
        encoded.set_position(0);
        assert_eq!(
            read_frame(&mut encoded).unwrap(),
            Some(IpcFrame {
                operation: Operation::GatewayResultData as u16,
                request_id: 17,
                payload: b"provisional".to_vec(),
            })
        );
        assert_eq!(read_frame(&mut encoded).unwrap(), None);
    }

    #[test]
    fn gateway_result_byte_counter_saturates() {
        let counter = std::sync::atomic::AtomicU64::new(u64::MAX - 2);
        saturating_add_counter(&counter, 1);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX - 1);
        saturating_add_counter(&counter, 4);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        saturating_add_counter(&counter, 1);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    struct AcceptMetadata;
    impl crate::supervisor::SubmissionMetadataValidator for AcceptMetadata {
        fn supports_versions(&self, manifest_version: u32, scope_version: u32) -> bool {
            manifest_version == 1 && scope_version == 1
        }

        fn validate(&self, _metadata: &crate::supervisor::SubmissionMetadata) -> bool {
            true
        }
    }

    #[test]
    fn gateway_service_reopens_quarantined_instance_before_rebinding() {
        let fixture_id = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "prdb-service-recovery-{}-{}",
            std::process::id(),
            fixture_id.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut bootstrap = crate::bootstrap::initialize(&root, "service_admin", i64::MAX)
            .expect("initialize service instance");
        bootstrap.take_secret().expect("take bootstrap secret");
        let instance = bootstrap
            .acknowledge()
            .expect("publish ready service instance");
        crate::storage_manager::mark_database_uncertain(instance.database());

        let socket_path = root.with_extension("gateway.sock");
        let listener_socket_path = socket_path.clone();
        let bind_count = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let bind_count_for_listener = Arc::clone(&bind_count);
        let shutdown_for_listener = Arc::clone(&shutdown);
        let bind_listener = move || {
            let count = bind_count_for_listener.fetch_add(1, Ordering::SeqCst);
            if listener_socket_path.exists() {
                std::fs::remove_file(&listener_socket_path)?;
            }
            let listener = super::bind_gateway_service_socket(&listener_socket_path)?;
            if count == 1 {
                shutdown_for_listener.store(true, Ordering::Release);
            }
            Ok(listener)
        };
        let staging = crate::supervisor::StagingStore::new(
            crate::supervisor::StagingLimits::default(),
            Arc::new(AcceptMetadata),
        )
        .expect("build staging store");
        let runtime = super::GatewayServiceRuntimeConfig {
            admission: super::GatewayAdmissionConfig {
                retention_period_us: i64::MAX,
                max_rows: 1,
                max_bytes: 64,
            },
            executor: super::GatewayExecutorConfig {
                cgroup_parent: root.clone(),
                resource_limits: crate::linux_sandbox::WorkerResourceLimits {
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    memory_max_bytes: 64 * 1024 * 1024,
                    max_processes: 16,
                },
                launch: crate::executor_launcher::ExecutorLaunchConfig {
                    executor_path: std::env::current_exe().unwrap(),
                    optimizer_path: std::env::current_exe().unwrap(),
                    scratch_parent: std::env::temp_dir(),
                    runtime_read_execute: Vec::new(),
                    runtime_read_only: Vec::new(),
                    spill_broker: None,
                    max_total_result_bytes: crate::query_abi::MAX_TOTAL_RESULT_BYTES,
                    max_sql_index_probe_candidates:
                        crate::query_abi::DEFAULT_SQL_INDEX_PROBE_CANDIDATES,
                    cleanup_timeout: Duration::from_millis(100),
                    prewarm_pool_size: 4,
                },
            },
            listener: super::GatewayServiceListenerConfig {
                expected_gateway_uid: unsafe { libc::geteuid() },
                max_connections: 1,
                idle_timeout: Duration::from_secs(1),
                accept_poll_interval: Duration::from_millis(1),
                outcome_maintenance_interval: Duration::from_secs(60),
                outcome_maintenance_batch: crate::outcome::MAX_OUTCOME_PRUNE_BATCH,
                statistics_maintenance_interval: Duration::from_secs(60),
            },
        };

        let instance = super::run_gateway_service_with_recovery(
            instance,
            crate::storage_manager::StorageManagerConfig::default(),
            &staging,
            runtime,
            shutdown,
            bind_listener,
            |_manager, _request_id, _stream, _invocation, _submission, _executor| {},
        )
        .expect("reopen and restart gateway listener");
        assert_eq!(bind_count.load(Ordering::SeqCst), 2);
        let manager = instance
            .storage_manager(crate::storage_manager::StorageManagerConfig::default())
            .expect("build manager after recovery");
        assert!(!manager.requires_reopen_after_commit_error());
        drop(manager);
        drop(instance);
        let _ = std::fs::remove_file(&socket_path);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn idle_gateway_service_periodically_reaps_expired_staging() {
        use crate::supervisor::{
            ChunkKind, PrepareSubmission, StagingLimits, StagingOwner, StagingStore, SubmissionKind,
        };
        use sha2::{Digest, Sha256};

        let root = std::env::temp_dir().join(format!("prdb-service-reaper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut bootstrap = crate::bootstrap::initialize(&root, "reaper_admin", i64::MAX)
            .expect("initialize service instance");
        bootstrap.take_secret().expect("take bootstrap secret");
        let instance = bootstrap
            .acknowledge()
            .expect("publish ready service instance");
        let manager = instance
            .storage_manager(crate::storage_manager::StorageManagerConfig::default())
            .expect("build storage manager");
        let mut expired = manager
            .begin_invocation([73; 16], [74; 16], 1, 1, 1)
            .expect("admit expired-outcome fixture");
        expired.abort().expect("persist expired outcome");
        assert!(
            crate::outcome::lookup_outcome(instance.database(), [73; 16], [74; 16], 0)
                .expect("lookup pre-maintenance outcome")
                .is_some()
        );

        let owner = StagingOwner::authenticated([1; 16], [2; 16]);
        let artifact = b"staged artifact";
        let mut requested_scope = b"PSC1\0\x01\x02\x02".to_vec();
        requested_scope.extend([1; 16]);
        let staging = StagingStore::new(
            StagingLimits {
                reservation_ttl: Duration::from_millis(5),
                ..StagingLimits::default()
            },
            Arc::new(AcceptMetadata),
        )
        .expect("build staging store");
        let reservation = staging
            .prepare(
                owner,
                PrepareSubmission {
                    submission_kind: SubmissionKind::NativeArtifact,
                    manifest_version: 1,
                    manifest: b"manifest".to_vec(),
                    artifact_bytes: artifact.len() as u64,
                    artifact_sha256: Sha256::digest(artifact).into(),
                    scope_version: 1,
                    requested_scope,
                    parameter_bytes: 0,
                    parameter_sha256: Sha256::digest([]).into(),
                    sql_data_bytes: 0,
                    sql_data_sha256: Sha256::digest([]).into(),
                    copy_rows_bytes: 0,
                    copy_rows_sha256: Sha256::digest([]).into(),
                    deadline_ms: 30_000,
                    workload_profile_id: crate::workload_profile::SMALL_OPERATIONAL_PROFILE_ID,
                    workload_profile:
                        crate::workload_profile::WorkloadProfileLimits::small_operational(),
                },
            )
            .expect("prepare staging reservation");
        staging
            .upload_chunk(
                owner,
                reservation.invocation_id,
                ChunkKind::Artifact,
                0,
                artifact,
            )
            .expect("upload artifact");

        let socket_path = root.with_extension("reaper.sock");
        let listener = super::bind_gateway_service_socket(&socket_path).expect("bind listener");
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_signal = Arc::clone(&shutdown);
        let shutdown_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            shutdown_signal.store(true, Ordering::Release);
        });
        let runtime = super::GatewayServiceRuntimeConfig {
            admission: super::GatewayAdmissionConfig {
                retention_period_us: i64::MAX,
                max_rows: 1,
                max_bytes: 64,
            },
            executor: super::GatewayExecutorConfig {
                cgroup_parent: root.clone(),
                resource_limits: crate::linux_sandbox::WorkerResourceLimits {
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    memory_max_bytes: 64 * 1024 * 1024,
                    max_processes: 16,
                },
                launch: crate::executor_launcher::ExecutorLaunchConfig {
                    executor_path: std::env::current_exe().expect("current executable"),
                    optimizer_path: std::env::current_exe().expect("current executable"),
                    scratch_parent: std::env::temp_dir(),
                    runtime_read_execute: Vec::new(),
                    runtime_read_only: Vec::new(),
                    spill_broker: None,
                    max_total_result_bytes: crate::query_abi::MAX_TOTAL_RESULT_BYTES,
                    max_sql_index_probe_candidates:
                        crate::query_abi::DEFAULT_SQL_INDEX_PROBE_CANDIDATES,
                    cleanup_timeout: Duration::from_millis(100),
                    prewarm_pool_size: 4,
                },
            },
            listener: super::GatewayServiceListenerConfig {
                expected_gateway_uid: unsafe { libc::geteuid() },
                max_connections: 1,
                idle_timeout: Duration::from_secs(1),
                accept_poll_interval: Duration::from_millis(1),
                outcome_maintenance_interval: Duration::from_millis(1),
                outcome_maintenance_batch: crate::outcome::MAX_OUTCOME_PRUNE_BATCH,
                statistics_maintenance_interval: Duration::from_secs(60),
            },
        };
        super::serve_gateway_service_listener(
            listener,
            &manager,
            &staging,
            runtime,
            shutdown,
            |_manager, _request_id, _stream, _invocation, _submission, _executor| {},
        )
        .expect("serve idle gateway listener");
        shutdown_thread.join().expect("join shutdown thread");
        assert!(
            crate::outcome::lookup_outcome(instance.database(), [73; 16], [74; 16], 0)
                .expect("lookup after service maintenance")
                .is_none()
        );
        assert_eq!(
            staging
                .close_connection(owner)
                .expect("close expired owner"),
            crate::supervisor::ConnectionClose::Discarded(Vec::new())
        );

        drop(manager);
        drop(instance);
        let _ = std::fs::remove_file(socket_path);
        std::fs::remove_dir_all(root).unwrap();
    }
}
