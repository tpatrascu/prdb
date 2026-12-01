use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkloadMode {
    Mixed,
    Tpcc,
    Tpch,
    /// Isolated single-thread INSERT latency microbenchmark: one OLTP
    /// thread repeatedly inserts `micro_insert_batch_rows` fresh rows into
    /// `h_orders` per statement, with no other query types or OLAP traffic
    /// diluting the percentiles. Exists to measure single/multi-row INSERT
    /// latency in isolation rather than as part of the mixed workload.
    MicroInsert,
}

/// Configuration for `prdb-bench provision`: schema/workload-profile setup
/// plus the initial TPC-C/TPC-H-style data load. Separate from
/// `RunTestConfig` so a loaded instance can be measured repeatedly without
/// re-provisioning or re-loading.
struct ProvisionConfig {
    address: String,
    admin_credentials: PathBuf,
    prdb_client: PathBuf,
    size_gb: f64,
    run_dir: PathBuf,
    oltp_threads: usize,
    insert_batch_size: usize,
    load_threads: usize,
}

impl Default for ProvisionConfig {
    fn default() -> Self {
        Self {
            address: "127.0.0.1:15432".to_owned(),
            admin_credentials: PathBuf::new(),
            prdb_client: PathBuf::from("target/release/prdb-client"),
            size_gb: 5.0,
            run_dir: PathBuf::new(),
            oltp_threads: 4,
            insert_batch_size: 1000,
            load_threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(8),
        }
    }
}

/// Configuration for `prdb-bench run-test`: the measurement workload against
/// an already-provisioned, already-loaded `--run-dir`.
struct RunTestConfig {
    address: String,
    admin_credentials: PathBuf,
    run_dir: PathBuf,
    /// Test-thread concurrency. If omitted, defaults to the `--oltp-threads`
    /// value `provision` used to size the dataset (read from
    /// `run-dir/provision.meta`). An explicit value may differ as long as it
    /// does not exceed the number of warehouses actually provisioned.
    oltp_threads: Option<usize>,
    olap_threads: usize,
    duration_secs: u64,
    warmup_secs: u64,
    workload: WorkloadMode,
    micro_insert_batch_rows: usize,
}

impl Default for RunTestConfig {
    fn default() -> Self {
        Self {
            address: "127.0.0.1:15432".to_owned(),
            admin_credentials: PathBuf::new(),
            run_dir: PathBuf::new(),
            oltp_threads: None,
            olap_threads: 2,
            duration_secs: 60,
            warmup_secs: 5,
            workload: WorkloadMode::Mixed,
            micro_insert_batch_rows: 1,
        }
    }
}

/// Parse (and discard) a deprecated `--keep-data` flag shared by both
/// subcommands: `provision` never deletes `--run-dir` and `run-test` only
/// ever adds a new timestamped `results/` subdirectory, so there is nothing
/// left for it to control, but existing invocations that still pass it
/// shouldn't hard-fail.
fn warn_keep_data_deprecated() {
    eprintln!(
        "prdb-bench: --keep-data is deprecated and ignored (provision/run-test never delete --run-dir)"
    );
}

fn print_provision_help() {
    println!(
        "prdb-bench provision [options]\n\
         --address IP:PORT             Gateway address (default 127.0.0.1:15432)\n\
         --admin-credentials PATH      Admin credentials file (required)\n\
         --prdb-client PATH            Path to prdb-client binary\n\
         --run-dir PATH                Persistent run directory (required)\n\
         --size-gb N                   Target database size in GB (default 5.0)\n\
         --oltp-threads N              Warehouse-count sizing input (default 4)\n\
         --insert-batch-size N         Target rows per COPY chunk for item/h_orders/lineitem (default 1000)\n\
         --load-threads N              Concurrent connections for initial data load (default: CPU core count)"
    );
}

fn parse_provision_args() -> Result<ProvisionConfig, String> {
    let mut cfg = ProvisionConfig::default();
    let mut args = env::args().skip(2);
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            print_provision_help();
            std::process::exit(0);
        }
        if flag == "--keep-data" {
            warn_keep_data_deprecated();
            continue;
        }
        let val = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--address" => cfg.address = val,
            "--admin-credentials" => cfg.admin_credentials = PathBuf::from(val),
            "--prdb-client" => cfg.prdb_client = PathBuf::from(val),
            "--run-dir" => cfg.run_dir = PathBuf::from(val),
            "--size-gb" => {
                cfg.size_gb = val.parse().map_err(|_| "invalid --size-gb")?;
                if cfg.size_gb <= 0.0 {
                    return Err("--size-gb must be positive".to_owned());
                }
            }
            "--oltp-threads" => {
                cfg.oltp_threads = val.parse().map_err(|_| "invalid --oltp-threads")?;
            }
            "--insert-batch-size" => {
                cfg.insert_batch_size = val.parse().map_err(|_| "invalid --insert-batch-size")?;
                if cfg.insert_batch_size == 0 {
                    return Err("--insert-batch-size must be positive".to_owned());
                }
            }
            "--load-threads" => {
                cfg.load_threads = val.parse().map_err(|_| "invalid --load-threads")?;
                if cfg.load_threads == 0 {
                    return Err("--load-threads must be positive".to_owned());
                }
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if cfg.admin_credentials.as_os_str().is_empty() {
        return Err("--admin-credentials is required".to_owned());
    }
    if cfg.run_dir.as_os_str().is_empty() {
        return Err("--run-dir is required".to_owned());
    }
    Ok(cfg)
}

fn print_run_test_help() {
    println!(
        "prdb-bench run-test [options]\n\
         --address IP:PORT             Gateway address (default 127.0.0.1:15432)\n\
         --admin-credentials PATH      Admin credentials file (required)\n\
         --run-dir PATH                Already-provisioned run directory (required)\n\
         --oltp-threads N              Concurrent TPC-C threads (default: provisioned value)\n\
         --olap-threads N              Concurrent TPC-H threads (default 2)\n\
         --duration-secs N             Measurement duration in seconds (default 60)\n\
         --warmup-secs N               Warmup duration in seconds (default 5)\n\
         --workload mixed|tpcc|tpch|micro-insert    Workload mode (default mixed)\n\
         --micro-insert-batch-rows N   Rows per INSERT statement in --workload micro-insert (default 1)"
    );
}

fn parse_run_test_args() -> Result<RunTestConfig, String> {
    let mut cfg = RunTestConfig::default();
    let mut args = env::args().skip(2);
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            print_run_test_help();
            std::process::exit(0);
        }
        if flag == "--keep-data" {
            warn_keep_data_deprecated();
            continue;
        }
        let val = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--address" => cfg.address = val,
            "--admin-credentials" => cfg.admin_credentials = PathBuf::from(val),
            "--run-dir" => cfg.run_dir = PathBuf::from(val),
            "--oltp-threads" => {
                cfg.oltp_threads = Some(val.parse().map_err(|_| "invalid --oltp-threads")?);
            }
            "--olap-threads" => {
                cfg.olap_threads = val.parse().map_err(|_| "invalid --olap-threads")?;
            }
            "--duration-secs" => {
                cfg.duration_secs = val.parse().map_err(|_| "invalid --duration-secs")?;
            }
            "--warmup-secs" => {
                cfg.warmup_secs = val.parse().map_err(|_| "invalid --warmup-secs")?;
            }
            "--workload" => match val.as_str() {
                "mixed" => cfg.workload = WorkloadMode::Mixed,
                "tpcc" => cfg.workload = WorkloadMode::Tpcc,
                "tpch" => cfg.workload = WorkloadMode::Tpch,
                "micro-insert" => cfg.workload = WorkloadMode::MicroInsert,
                _ => return Err(format!("invalid --workload: {val}")),
            },
            "--micro-insert-batch-rows" => {
                cfg.micro_insert_batch_rows = val
                    .parse()
                    .map_err(|_| "invalid --micro-insert-batch-rows")?;
                if cfg.micro_insert_batch_rows == 0 {
                    return Err("--micro-insert-batch-rows must be positive".to_owned());
                }
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if cfg.admin_credentials.as_os_str().is_empty() {
        return Err("--admin-credentials is required".to_owned());
    }
    if cfg.run_dir.as_os_str().is_empty() {
        return Err("--run-dir is required".to_owned());
    }
    Ok(cfg)
}

/// Configuration for `prdb-bench wait-ready`: poll a gateway address until it
/// can authenticate a connection, which only succeeds once its backend
/// (the supervisor, reached over a Unix socket) is actually reachable --
/// unlike a bare TCP connect, which the gateway accepts immediately
/// regardless of backend state.
struct WaitReadyConfig {
    address: String,
    admin_credentials: PathBuf,
    timeout_secs: u64,
}

impl Default for WaitReadyConfig {
    fn default() -> Self {
        Self {
            address: "127.0.0.1:15432".to_owned(),
            admin_credentials: PathBuf::new(),
            timeout_secs: 30,
        }
    }
}

fn print_wait_ready_help() {
    println!(
        "prdb-bench wait-ready [options]\n\
         --address IP:PORT             Gateway address (default 127.0.0.1:15432)\n\
         --admin-credentials PATH      Admin credentials file (required)\n\
         --timeout-secs N              Give up after this many seconds (default 30)"
    );
}

fn parse_wait_ready_args() -> Result<WaitReadyConfig, String> {
    let mut cfg = WaitReadyConfig::default();
    let mut args = env::args().skip(2);
    while let Some(flag) = args.next() {
        if flag == "--help" || flag == "-h" {
            print_wait_ready_help();
            std::process::exit(0);
        }
        let val = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--address" => cfg.address = val,
            "--admin-credentials" => cfg.admin_credentials = PathBuf::from(val),
            "--timeout-secs" => {
                cfg.timeout_secs = val.parse().map_err(|_| "invalid --timeout-secs")?;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if cfg.admin_credentials.as_os_str().is_empty() {
        return Err("--admin-credentials is required".to_owned());
    }
    Ok(cfg)
}

/// Poll until the gateway accepts a connection and authenticates it against
/// its backend. Authentication only completes once the gateway has already
/// dialed the supervisor's Unix socket successfully (see
/// `run_gateway_worker_pool` in `gateway.rs`), so a successful auth round
/// trip proves the whole TCP-gateway-supervisor chain is live, not just that
/// the TCP port is open. `run_benchmark.sh` calls this right after
/// restarting an instance, since `systemctl --user is-active` only means the
/// process was exec'd, not that it can serve a query yet.
fn run_wait_ready() -> Result<(), String> {
    use prdb_engine::client_credentials::read_client_credentials;
    use prdb_engine::client_submit::AdminClient;

    let cfg = parse_wait_ready_args()?;
    let address: std::net::SocketAddr = cfg
        .address
        .parse()
        .map_err(|e| format!("invalid --address {}: {e}", cfg.address))?;
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout_secs);
    loop {
        let mut creds = read_client_credentials(&cfg.admin_credentials)
            .map_err(|e| format!("failed to read admin credentials: {e}"))?;
        match AdminClient::connect_authenticated_with_timeout(
            address,
            creds.token_id,
            &mut creds.token_secret,
            Duration::from_secs(5),
        ) {
            Ok(_admin) => return Ok(()),
            Err(e) if Instant::now() >= deadline => {
                return Err(format!(
                    "instance at {address} did not become ready within {}s (last error: {e})",
                    cfg.timeout_secs
                ));
            }
            Err(_) => {}
        }
        thread::sleep(Duration::from_millis(250));
    }
}

/// `provision` writes the `--size-gb`/`--oltp-threads` it actually used to
/// size the loaded dataset into `run-dir/provision.meta`. `run-test` must
/// read this back rather than trust its own flags, since the warehouse count
/// (and therefore OLTP thread warehouse targeting) was fixed at load time.
fn write_provision_meta(run_dir: &Path, size_gb: f64, oltp_threads: usize) -> Result<(), String> {
    let path = run_dir.join("provision.meta");
    fs::write(
        &path,
        format!("SIZE_GB={size_gb}\nOLTP_THREADS={oltp_threads}\n"),
    )
    .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn read_provision_meta(run_dir: &Path) -> Result<(f64, usize), String> {
    let path = run_dir.join("provision.meta");
    let text = fs::read_to_string(&path).map_err(|e| {
        format!(
            "failed to read {} (run `prdb-bench provision` for this --run-dir first): {e}",
            path.display()
        )
    })?;
    let mut size_gb = None;
    let mut oltp_threads = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("SIZE_GB=") {
            size_gb = v.parse().ok();
        }
        if let Some(v) = line.strip_prefix("OLTP_THREADS=") {
            oltp_threads = v.parse().ok();
        }
    }
    let size_gb = size_gb.ok_or_else(|| format!("missing SIZE_GB in {}", path.display()))?;
    let oltp_threads =
        oltp_threads.ok_or_else(|| format!("missing OLTP_THREADS in {}", path.display()))?;
    Ok((size_gb, oltp_threads))
}

type QueryLogger = Arc<Mutex<BufWriter<File>>>;

fn log_query(
    logger: &QueryLogger,
    phase: &str,
    user: &str,
    workload: &str,
    elapsed_us: u64,
    ok: bool,
    sql: &str,
) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let status = if ok { "OK" } else { "ERR" };
    if let Ok(mut guard) = logger.lock() {
        let _ = writeln!(
            guard,
            "[{ts_ms}] phase={phase} user={user} workload={workload} status={status} elapsed_ms={:.3}\n{sql}",
            elapsed_us as f64 / 1000.0
        );
        let _ = guard.flush();
    }
}

fn run_admin_sql(cfg: &ProvisionConfig, logger: &QueryLogger, sql: &str) -> Result<String, String> {
    let t0 = Instant::now();
    let mut child = Command::new(&cfg.prdb_client)
        .args(["admin-sql", "--address", &cfg.address, "--credentials"])
        .arg(&cfg.admin_credentials)
        .args(["--sql-file", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn prdb-client admin-sql: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql.as_bytes())
            .map_err(|e| format!("failed to write admin-sql stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for admin-sql: {e}"))?;
    let elapsed_us = t0.elapsed().as_micros() as u64;
    log_query(
        logger,
        "admin_sql",
        "admin",
        "admin",
        elapsed_us,
        out.status.success(),
        sql.trim_end(),
    );
    if !out.status.success() {
        return Err(format!(
            "admin-sql failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run an admin SQL statement that has no idempotent form (unlike the
/// `CREATE ... IF NOT EXISTS`/`CREATE OR REPLACE ...` statements used
/// elsewhere in provisioning) but whose only failure mode in practice is
/// "already applied by a prior `provision` attempt against this --run-dir"
/// -- GRANT has no conditional SQL syntax, and re-granting an
/// already-granted privilege is rejected outright. Treat failure as a
/// warning rather than aborting the whole provisioning run.
fn run_admin_sql_idempotent(cfg: &ProvisionConfig, logger: &QueryLogger, sql: &str) {
    if let Err(error) = run_admin_sql(cfg, logger, sql) {
        println!("prdb-bench: {sql} failed (assuming already applied from a prior run): {error}");
    }
}

fn create_bench_users_and_credentials(
    cfg: &ProvisionConfig,
    oltp_creds_path: &Path,
    olap_creds_path: &Path,
    micro_insert_creds_path: &Path,
) -> Result<(), String> {
    use prdb_engine::client_credentials::{read_client_credentials, write_client_credentials};
    use prdb_engine::client_protocol::ClientCredentials;
    use prdb_engine::client_submit::AdminClient;
    use std::net::SocketAddr;

    let addr: SocketAddr = cfg
        .address
        .parse()
        .map_err(|e| format!("invalid address {}: {e}", cfg.address))?;
    let mut admin_creds =
        read_client_credentials(&cfg.admin_credentials).map_err(|e| e.to_string())?;
    let mut admin = AdminClient::connect_authenticated(
        addr,
        admin_creds.token_id,
        &mut admin_creds.token_secret,
    )
    .map_err(|e| e.to_string())?;

    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_micros() as i64;
    let expires_at_us = now_us + 86_400_000_000;

    // `provision` never deletes --run-dir, so a retry after a failure further
    // along (e.g. during data load) re-enters this function with these users
    // already created from the prior attempt -- `create_user_with_profile`
    // has no idempotent form and hard-fails on a duplicate name. The
    // credentials file is the durable record of "already provisioned" for a
    // given user here: if it's already on disk, the user (and its token)
    // already exist, so skip straight past creation and token issuance.
    let create_bench_user = |admin: &mut AdminClient,
                             name: &str,
                             profile: &str,
                             creds_path: &Path|
     -> Result<(), String> {
        if creds_path.exists() {
            return Ok(());
        }
        let user = admin
            .create_user_with_profile(name, profile)
            .map_err(|e| format!("create {name} failed: {e}"))?;
        let mut tok = admin
            .issue_token(user.identity_id, profile, expires_at_us)
            .map_err(|e| format!("issue {name} token failed: {e}"))?;
        write_client_credentials(
            creds_path,
            &ClientCredentials {
                token_id: tok.token_id,
                token_secret: *tok.token_secret(),
            },
        )
        .map_err(|e| e.to_string())?;
        let _ = &mut tok;
        Ok(())
    };

    create_bench_user(&mut admin, "bench_oltp_user", "bench_oltp", oltp_creds_path)?;
    create_bench_user(&mut admin, "bench_olap_user", "bench_olap", olap_creds_path)?;
    create_bench_user(
        &mut admin,
        "bench_micro_insert_user",
        "bench_micro_insert",
        micro_insert_creds_path,
    )?;
    Ok(())
}

/// Sleep this long after a failed query submission before a worker loop
/// retries. Without it, a worker whose backend connection is down (e.g. the
/// server mid-restart) busy-spins at syscall speed, turning a few seconds of
/// real unavailability into hundreds of thousands of counted "errors".
const WORKER_ERROR_BACKOFF: Duration = Duration::from_millis(100);

const LINEITEMS_PER_ORDER: usize = 4;

/// Approximate on-disk bytes per lineitem row, used to size the generated
/// dataset. This is a calibration estimate, not a measured on-disk figure:
/// it covers this schema's exact tuple encoding (engine/src/tuple.rs: a
/// 20-byte tuple header plus a 5-byte state/length prefix per column,
/// encoding 4 BIGINT + 4 DECIMAL + 2 one-byte TEXT + 1 BIGINT columns = 181
/// bytes) plus a rough allowance for its `idx_lineitem_pk` index entry. It
/// does not account for redb's own page/B-tree overhead or MVCC version
/// chains, so treat the resulting database size as approximate, not exact.
const LINEITEM_ROW_BYTES: u64 = 220;

/// Derive (warehouses, items, h_orders) so the generated lineitem table --
/// which dominates total bytes the same way it does in real TPC-H --
/// actually reaches the requested `--size-gb`. The previous formula here
/// (`warehouses = size_gb / 0.1`, with warehouses only weakly related to
/// row counts) undershot any requested size by roughly two orders of
/// magnitude; this derives row counts directly from the target byte count.
fn dataset_sizes(size_gb: f64, oltp_threads: usize) -> (usize, usize, usize) {
    let target_bytes = (size_gb * 1024.0 * 1024.0 * 1024.0).round() as u64;
    let total_lineitems =
        (target_bytes / LINEITEM_ROW_BYTES).max(LINEITEMS_PER_ORDER as u64) as usize;
    let h_orders = (total_lineitems / LINEITEMS_PER_ORDER).max(100);
    // At least one warehouse per OLTP thread, so tpcc_payment_update's
    // per-thread round robin (`w_id = (tid % warehouses) + 1`) doesn't
    // collapse every thread onto the same row regardless of --size-gb.
    let warehouses = (h_orders / 500).max(1).max(oltp_threads.max(1));
    let items = (warehouses * 200).clamp(200, 50_000_000);
    (warehouses, items, h_orders)
}

fn compute_profile_limits(size_gb: f64) -> (u64, u64, u64, u64, u64, u64, u64) {
    // Baseline is the verified 0.1 GB run.
    let scale = (size_gb / 0.1).max(1.0);
    let sqrt_scale = scale.sqrt();

    let oltp_mem = ((512.0 * 1024.0 * 1024.0) * sqrt_scale)
        .min(1024.0 * 1024.0 * 1024.0)
        .round() as u64;
    let oltp_deadline = (60_000.0 * sqrt_scale.min(4.0)).round() as u64;

    let olap_mem = ((2.0 * 1024.0 * 1024.0 * 1024.0) * sqrt_scale)
        .min(8.0 * 1024.0 * 1024.0 * 1024.0)
        .round() as u64;
    let olap_scan_work = (50_000_000.0 * scale).round() as u64;
    let olap_result_bytes = ((256.0 * 1024.0 * 1024.0) * sqrt_scale)
        .min(2.0 * 1024.0 * 1024.0 * 1024.0)
        .round() as u64;
    let olap_spill_bytes = ((32.0 * 1024.0 * 1024.0 * 1024.0) * sqrt_scale)
        .min(32.0 * 1024.0 * 1024.0 * 1024.0)
        .round() as u64;
    let olap_deadline = (600_000.0 * sqrt_scale).min(3_600_000.0).round() as u64;

    (
        oltp_mem,
        oltp_deadline,
        olap_mem,
        olap_scan_work,
        olap_result_bytes,
        olap_spill_bytes,
        olap_deadline,
    )
}

fn provision_profiles_and_schema(
    cfg: &ProvisionConfig,
    logger: &QueryLogger,
    oltp_creds_path: &Path,
    olap_creds_path: &Path,
    micro_insert_creds_path: &Path,
) -> Result<(), String> {
    let (
        oltp_mem,
        oltp_deadline,
        olap_mem,
        olap_scan_work,
        olap_result_bytes,
        olap_spill_bytes,
        olap_deadline,
    ) = compute_profile_limits(cfg.size_gb);
    println!(
        "prdb-bench: configuring profiles for {:.2} GB (oltp_mem={} MiB, olap_mem={} MiB, olap_scan_work={}, olap_result_bytes={} MiB, olap_spill={} GiB)",
        cfg.size_gb,
        oltp_mem / (1024 * 1024),
        olap_mem / (1024 * 1024),
        olap_scan_work,
        olap_result_bytes / (1024 * 1024),
        olap_spill_bytes / (1024 * 1024 * 1024),
    );
    let oltp_profile_sql = format!(
        "CREATE WORKLOAD PROFILE IF NOT EXISTS bench_oltp FROM large_operational WITH (memory_max_bytes = {oltp_mem}, max_invocation_scan_work = {olap_scan_work}, max_deadline_ms = {oltp_deadline});"
    );
    let olap_profile_sql = format!(
        "CREATE WORKLOAD PROFILE IF NOT EXISTS bench_olap FROM large_analytical WITH (memory_max_bytes = {olap_mem}, max_invocation_scan_work = {olap_scan_work}, max_total_result_bytes = {olap_result_bytes}, spill_max_bytes = {olap_spill_bytes}, max_deadline_ms = {olap_deadline});"
    );
    // The micro-insert workload is a latency-sensitive operational writer,
    // same class as OLTP, so it shares bench_oltp's sizing rather than
    // inheriting admin's bench_load profile (tuned for bulk COPY throughput,
    // not single-row insert latency).
    let micro_insert_profile_sql = format!(
        "CREATE WORKLOAD PROFILE IF NOT EXISTS bench_micro_insert FROM large_operational WITH (memory_max_bytes = {oltp_mem}, max_deadline_ms = {oltp_deadline});"
    );
    // The initial data load runs cfg.load_threads concurrent interactive-sql
    // submissions as the "admin" principal. Left unassigned, "admin" keeps
    // the built-in small_operational profile (max_active_per_principal = 16),
    // which rejects most of those submissions with StagingError::ResourceLimit
    // once --load-threads exceeds it. Give "admin" a profile sized to the
    // requested load concurrency, with headroom for stragglers.
    //
    // Each load batch is now submitted as a single autocommit package
    // (see generate_and_load_data), so up to ~60 statements / ~4096 rows
    // execute as ONE invocation rather than many. large_operational's
    // default max_invocation_scan_work (131_072) was sized for one
    // statement per invocation and is exceeded well before that many rows'
    // worth of index-uniqueness/policy scan work completes, aborting the
    // load with ScanBudgetExceeded. Reuse olap_scan_work's sizing (already
    // generous and scaled with --size-gb) for the load profile too.
    let load_concurrency = (cfg.load_threads.max(1) as u64 * 2).clamp(64, 256);
    // Based on bulk_load (not large_operational) so item/h_orders/lineitem's
    // COPY invocations aren't rejected at PREPARE time: only bulk_load sets
    // max_copy_rows_bytes/copy_chunk_max_rows/copy_chunk_max_write_bytes to
    // anything nonzero (see WorkloadProfileLimits::bulk_load()).
    let load_profile_sql = format!(
        "CREATE WORKLOAD PROFILE IF NOT EXISTS bench_load FROM bulk_load WITH (max_active_per_principal = {load_concurrency}, max_active_for_profile = {load_concurrency}, max_pending_per_principal = {load_concurrency}, max_live_reservations_per_principal = {load_concurrency}, max_invocation_scan_work = {olap_scan_work});"
    );
    let pre_stmts = [
        "CREATE SCHEMA IF NOT EXISTS bench;",
        oltp_profile_sql.as_str(),
        olap_profile_sql.as_str(),
        micro_insert_profile_sql.as_str(),
        load_profile_sql.as_str(),
    ];
    for stmt in pre_stmts {
        run_admin_sql(cfg, logger, stmt)?;
    }
    // `ALTER USER ... WORKLOAD PROFILE` has no `IF NOT EXISTS`-style
    // idempotent form: the server rejects it outright as a no-op once admin
    // is already on bench_load (e.g. because a prior `provision` run got
    // this far before failing later, during the data load).
    run_admin_sql_idempotent(cfg, logger, "ALTER USER admin WORKLOAD PROFILE bench_load;");
    create_bench_users_and_credentials(
        cfg,
        oltp_creds_path,
        olap_creds_path,
        micro_insert_creds_path,
    )?;
    for stmt in [
        "GRANT USAGE ON SCHEMA bench TO USER admin;",
        "GRANT USAGE ON SCHEMA bench TO USER bench_oltp_user;",
        "GRANT USAGE ON SCHEMA bench TO USER bench_olap_user;",
        "GRANT USAGE ON SCHEMA bench TO USER bench_micro_insert_user;",
    ] {
        run_admin_sql_idempotent(cfg, logger, stmt);
    }
    let stmts = [
        "CREATE TABLE IF NOT EXISTS bench.warehouse (w_id BIGINT NOT NULL, w_name TEXT NOT NULL, w_ytd DECIMAL(12,2) NOT NULL, w_tax DECIMAL(4,4) NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.district (d_id BIGINT NOT NULL, d_w_id BIGINT NOT NULL, d_name TEXT NOT NULL, d_ytd DECIMAL(12,2) NOT NULL, d_next_o_id BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.customer (c_id BIGINT NOT NULL, c_d_id BIGINT NOT NULL, c_w_id BIGINT NOT NULL, c_last TEXT NOT NULL, c_balance DECIMAL(12,2) NOT NULL, c_ytd_payment DECIMAL(12,2) NOT NULL, c_payment_cnt BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.orders (o_id BIGINT NOT NULL, o_d_id BIGINT NOT NULL, o_w_id BIGINT NOT NULL, o_c_id BIGINT NOT NULL, o_ol_cnt BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.order_line (ol_o_id BIGINT NOT NULL, ol_d_id BIGINT NOT NULL, ol_w_id BIGINT NOT NULL, ol_number BIGINT NOT NULL, ol_i_id BIGINT NOT NULL, ol_amount DECIMAL(12,2) NOT NULL, ol_quantity BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.stock (s_i_id BIGINT NOT NULL, s_w_id BIGINT NOT NULL, s_quantity BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.item (i_id BIGINT NOT NULL, i_name TEXT NOT NULL, i_price DECIMAL(10,2) NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.region (r_regionkey BIGINT NOT NULL, r_name TEXT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.nation (n_nationkey BIGINT NOT NULL, n_name TEXT NOT NULL, n_regionkey BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.supplier (s_suppkey BIGINT NOT NULL, s_name TEXT NOT NULL, s_nationkey BIGINT NOT NULL, s_acctbal DECIMAL(12,2) NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.part (p_partkey BIGINT NOT NULL, p_name TEXT NOT NULL, p_size BIGINT NOT NULL, p_retailprice DECIMAL(12,2) NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.h_orders (o_orderkey BIGINT NOT NULL, o_custkey BIGINT NOT NULL, o_orderstatus TEXT NOT NULL, o_totalprice DECIMAL(12,2) NOT NULL, o_orderdate BIGINT NOT NULL);",
        "CREATE TABLE IF NOT EXISTS bench.lineitem (l_orderkey BIGINT NOT NULL, l_partkey BIGINT NOT NULL, l_suppkey BIGINT NOT NULL, l_linenumber BIGINT NOT NULL, l_quantity DECIMAL(12,2) NOT NULL, l_extendedprice DECIMAL(12,2) NOT NULL, l_discount DECIMAL(4,2) NOT NULL, l_tax DECIMAL(4,2) NOT NULL, l_returnflag TEXT NOT NULL, l_linestatus TEXT NOT NULL, l_shipdate BIGINT NOT NULL);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_warehouse_pk ON bench.warehouse (w_id);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_district_pk ON bench.district (d_w_id, d_id);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_customer_pk ON bench.customer (c_w_id, c_d_id, c_id);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_pk ON bench.orders (o_w_id, o_d_id, o_id);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_order_line_pk ON bench.order_line (ol_w_id, ol_d_id, ol_o_id, ol_number);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_stock_pk ON bench.stock (s_w_id, s_i_id);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_item_pk ON bench.item (i_id);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_region_pk ON bench.region (r_regionkey);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_nation_pk ON bench.nation (n_nationkey);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_supplier_pk ON bench.supplier (s_suppkey);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_part_pk ON bench.part (p_partkey);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_h_orders_pk ON bench.h_orders (o_orderkey);",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_lineitem_pk ON bench.lineitem (l_orderkey, l_linenumber);",
    ];
    for stmt in stmts {
        run_admin_sql(cfg, logger, stmt)?;
    }

    let tables: [(&str, &str); 13] = [
        ("warehouse", "w_id, w_name, w_ytd, w_tax"),
        ("district", "d_id, d_w_id, d_name, d_ytd, d_next_o_id"),
        (
            "customer",
            "c_id, c_d_id, c_w_id, c_last, c_balance, c_ytd_payment, c_payment_cnt",
        ),
        ("orders", "o_id, o_d_id, o_w_id, o_c_id, o_ol_cnt"),
        (
            "order_line",
            "ol_o_id, ol_d_id, ol_w_id, ol_number, ol_i_id, ol_amount, ol_quantity",
        ),
        ("stock", "s_i_id, s_w_id, s_quantity"),
        ("item", "i_id, i_name, i_price"),
        ("region", "r_regionkey, r_name"),
        ("nation", "n_nationkey, n_name, n_regionkey"),
        ("supplier", "s_suppkey, s_name, s_nationkey, s_acctbal"),
        ("part", "p_partkey, p_name, p_size, p_retailprice"),
        (
            "h_orders",
            "o_orderkey, o_custkey, o_orderstatus, o_totalprice, o_orderdate",
        ),
        (
            "lineitem",
            "l_orderkey, l_partkey, l_suppkey, l_linenumber, l_quantity, l_extendedprice, l_discount, l_tax, l_returnflag, l_linestatus, l_shipdate",
        ),
    ];
    for (t, cols) in tables {
        // GRANT has no idempotent SQL form, so use the tolerant helper (a
        // retry re-running this against already-granted tables from a prior
        // provision attempt must not hard-fail).
        for stmt in [
            format!("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bench.{t} TO USER admin;"),
            format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bench.{t} TO USER bench_oltp_user;"
            ),
            format!("GRANT SELECT ON TABLE bench.{t} TO USER bench_olap_user;"),
            format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE bench.{t} TO USER bench_micro_insert_user;"
            ),
        ] {
            run_admin_sql_idempotent(cfg, logger, &stmt);
        }
        // `CREATE OR REPLACE POLICY` requires the policy to already exist
        // (it rejects replacing an absent one), so it cannot substitute for
        // `IF NOT EXISTS` on a first-time, fresh-instance provisioning run.
        // Use plain `CREATE POLICY` with the same tolerant helper as GRANT
        // instead: these statements never change content between runs, so
        // a retry's only failure mode is "already created previously".
        for stmt in [
            format!(
                "CREATE ROW POLICY allow_sel_{t} ON bench.{t} FOR SELECT TO USER admin, USER bench_oltp_user, USER bench_olap_user, USER bench_micro_insert_user AS ALLOW USING (TRUE);"
            ),
            format!(
                "CREATE ROW POLICY allow_ins_{t} ON bench.{t} FOR INSERT TO USER admin, USER bench_oltp_user, USER bench_micro_insert_user AS ALLOW WITH CHECK (TRUE);"
            ),
            format!(
                "CREATE ROW POLICY allow_upd_{t} ON bench.{t} FOR UPDATE TO USER admin, USER bench_oltp_user, USER bench_micro_insert_user AS ALLOW USING (TRUE) WITH CHECK (TRUE);"
            ),
            format!(
                "CREATE ROW POLICY allow_del_{t} ON bench.{t} FOR DELETE TO USER admin, USER bench_oltp_user, USER bench_micro_insert_user AS ALLOW USING (TRUE);"
            ),
            format!(
                "CREATE CELL POLICY allow_cell_sel_{t} ON bench.{t} ({cols}) FOR SELECT TO USER admin, USER bench_oltp_user, USER bench_olap_user, USER bench_micro_insert_user AS ALLOW USING (TRUE);"
            ),
            format!(
                "CREATE CELL POLICY allow_cell_ins_{t} ON bench.{t} ({cols}) FOR INSERT TO USER admin, USER bench_oltp_user, USER bench_micro_insert_user AS ALLOW WITH CHECK (TRUE);"
            ),
            format!(
                "CREATE CELL POLICY allow_cell_upd_{t} ON bench.{t} ({cols}) FOR UPDATE TO USER admin, USER bench_oltp_user, USER bench_micro_insert_user AS ALLOW USING (TRUE) WITH CHECK (TRUE);"
            ),
        ] {
            run_admin_sql_idempotent(cfg, logger, &stmt);
        }
    }
    Ok(())
}

fn generate_scope(
    cfg: &ProvisionConfig,
    credentials_path: &Path,
    output: &Path,
    table_names: &[&str],
    rel_ops: &[prdb_engine::authorization::Operation],
    col_ops: &[prdb_engine::authorization::Operation],
) -> Result<(), String> {
    use prdb_engine::client_credentials::read_client_credentials;
    use prdb_engine::client_submit::MetadataClient;
    use prdb_engine::submission_scope::RequestedScopeBuilder;
    use std::net::SocketAddr;

    let addr: SocketAddr = cfg
        .address
        .parse()
        .map_err(|e| format!("invalid address {}: {e}", cfg.address))?;
    let mut credentials = read_client_credentials(credentials_path).map_err(|e| e.to_string())?;
    let mut client = MetadataClient::connect_authenticated(
        addr,
        credentials.token_id,
        &mut credentials.token_secret,
    )
    .map_err(|e| e.to_string())?;
    let schemas = client.list_schemas().map_err(|e| e.to_string())?;
    let schema = schemas
        .iter()
        .find(|s| s.name == "bench")
        .ok_or_else(|| "schema \"bench\" is not visible".to_owned())?;
    let relations = client
        .list_relations(schema.schema_id)
        .map_err(|e| e.to_string())?;

    let mut builder = RequestedScopeBuilder::new();
    builder
        .include_schema(schema)
        .map_err(|e| format!("include_schema failed: {e:?}"))?;
    for rel in &relations {
        if !table_names.contains(&rel.name.as_str()) {
            continue;
        }
        builder
            .include_relation(schema, rel, rel_ops)
            .map_err(|e| format!("include_relation {} failed: {e:?}", rel.name))?;
        let columns = client
            .list_columns(schema.schema_id, rel.relation_id)
            .map_err(|e| e.to_string())?;
        for col in &columns {
            builder
                .include_column(schema, rel, col, col_ops)
                .map_err(|e| format!("include_column {}.{} failed: {e:?}", rel.name, col.name))?;
        }
    }
    let bytes = builder
        .encode()
        .map_err(|e| format!("scope encode failed: {e:?}"))?;
    fs::write(output, bytes).map_err(|e| format!("failed to write scope: {e}"))?;
    Ok(())
}

/// One unit of work handed to a load worker thread: either literal SQL text
/// (region/nation/warehouse/district, item's seed rows) or a pre-built
/// `COPY` chunk (item/h_orders/lineitem; see `copy_client.rs`).
enum LoadWorkItem {
    Sql(String),
    Copy {
        table: &'static str,
        sql_data: Vec<u8>,
        copy_rows: Vec<u8>,
        row_count: usize,
    },
}

fn generate_and_load_data(
    cfg: &ProvisionConfig,
    logger: &QueryLogger,
    admin_scope: &Path,
    query_dir: &Path,
) -> Result<(), String> {
    let load_threads = cfg.load_threads.max(1);
    // The original fixed 60s budget was sized for the default 1000-row
    // chunk. A larger --insert-batch-size needs proportionally more time to
    // encode/upload/commit; scale with it, floored at the original 60s.
    // The supervisor's global admission ceiling is lower than bulk_load's
    // profile ceiling, so cap at the value PREPARE will actually accept.
    let load_deadline_ms = ((60_000.0 * (cfg.insert_batch_size as f64 / 1000.0)).max(60_000.0))
        .min(prdb_engine::supervisor::DEFAULT_MAX_DEADLINE_MS as f64)
        as u64;
    let copy_timings = env::var_os("PRDB_BENCH_COPY_TIMINGS").is_some_and(|value| value == "1");
    let load_clock = Instant::now();
    let (sender, receiver) = mpsc::sync_channel::<LoadWorkItem>(load_threads * 4);
    let receiver = Arc::new(Mutex::new(receiver));
    let failed = Arc::new(AtomicBool::new(false));
    let first_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let address: std::net::SocketAddr = cfg
        .address
        .parse()
        .map_err(|e| format!("invalid address {}: {e}", cfg.address))?;
    let mut workers = Vec::with_capacity(load_threads);
    for worker_id in 0..load_threads {
        let receiver = Arc::clone(&receiver);
        let failed = Arc::clone(&failed);
        let first_error = Arc::clone(&first_error);
        let logger = Arc::clone(logger);
        let admin_credentials = cfg.admin_credentials.clone();
        let admin_scope = admin_scope.to_path_buf();
        let receipt_path = query_dir.join(format!("load_receipt_t{worker_id}.receipt"));
        workers.push(thread::spawn(move || {
            let credentials = match prdb_engine::client_credentials::read_client_credentials(
                &admin_credentials,
            ) {
                Ok(c) => c,
                Err(e) => {
                    let mut slot = first_error.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(format!("failed to read admin credentials: {e}"));
                    }
                    failed.store(true, Ordering::Relaxed);
                    return;
                }
            };
            let token_id = credentials.token_id;
            let token_secret = zeroize::Zeroizing::new(credentials.token_secret);
            let scope_bytes = match fs::read(&admin_scope) {
                Ok(bytes) => bytes,
                Err(e) => {
                    let mut slot = first_error.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(format!("failed to read admin scope: {e}"));
                    }
                    failed.store(true, Ordering::Relaxed);
                    return;
                }
            };
            let mut persistent = None;
            let mut copy_chunk = 0;
            loop {
                let item = {
                    let rx = receiver.lock().unwrap();
                    rx.recv()
                };
                let item = match item {
                    Ok(item) => item,
                    Err(_) => break,
                };
                let call_credentials = prdb_engine::client_protocol::ClientCredentials {
                    token_id,
                    token_secret: *token_secret,
                };
                let t0 = Instant::now();
                let (res, log_label) = match &item {
                    LoadWorkItem::Sql(sql) => {
                        let outcome = prdb_engine::client_sql_runner::run_autocommit_sql(
                            address,
                            call_credentials,
                            "bench",
                            sql.as_bytes(),
                            &scope_bytes,
                            &receipt_path,
                            &mut [],
                            load_deadline_ms,
                            &mut persistent,
                        );
                        (autocommit_result(outcome), sql.trim_end().to_owned())
                    }
                    LoadWorkItem::Copy {
                        table,
                        sql_data,
                        copy_rows,
                        row_count,
                    } => {
                        copy_chunk += 1;
                        let mut observe = |sample: prdb_engine::copy_client::CopyAttempt| {
                            let invocation_id = sample.invocation_id.map_or_else(
                                || "-".to_owned(),
                                |id| format!("{:032x}", u128::from_be_bytes(id)),
                            );
                            eprintln!(
                                "copy_attempt worker={worker_id} chunk={copy_chunk} table={table} attempt={} id={invocation_id} rows={row_count} bytes={} outcome={} upload_us={}",
                                sample.attempt,
                                copy_rows.len(),
                                sample.outcome,
                                sample.upload_and_seal.as_micros()
                            );
                        };
                        let outcome = prdb_engine::copy_client::run_copy_chunk_observed(
                            address,
                            call_credentials,
                            sql_data,
                            copy_rows,
                            &scope_bytes,
                            &receipt_path,
                            load_deadline_ms,
                            &mut persistent,
                            copy_timings.then_some(&mut observe as &mut dyn FnMut(_)),
                        );
                        if copy_timings {
                            let end_us = load_clock.elapsed().as_micros();
                            let start_us = t0.duration_since(load_clock).as_micros();
                            eprintln!(
                                "copy_batch worker={worker_id} chunk={copy_chunk} table={table} rows={row_count} bytes={} success={} start_us={start_us} end_us={end_us}",
                                copy_rows.len(),
                                matches!(outcome, Ok(prdb_engine::client_sql_runner::AutocommitOutcome::Completed)),
                            );
                        }
                        (
                            autocommit_result(outcome),
                            format!("<COPY chunk, {row_count} rows>"),
                        )
                    }
                };
                let elapsed_us = t0.elapsed().as_micros() as u64;
                log_query(
                    &logger,
                    "data_load",
                    "admin",
                    "bulk_load",
                    elapsed_us,
                    res.is_ok(),
                    &log_label,
                );
                if let Err(e) = res {
                    let mut slot = first_error.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(e);
                    }
                    failed.store(true, Ordering::Relaxed);
                }
            }
        }));
    }
    let load_batch = |sql: &str| -> Result<(), String> {
        if failed.load(Ordering::Relaxed) {
            return Err("data load aborted after a worker failure".to_owned());
        }
        sender
            .send(LoadWorkItem::Sql(sql.to_owned()))
            .map_err(|_| "load worker pool closed unexpectedly".to_owned())
    };
    let load_copy_chunk = |schema: &str,
                           table: &'static str,
                           columns: &[&str],
                           copy_rows: Vec<u8>,
                           row_count: usize|
     -> Result<(), String> {
        if failed.load(Ordering::Relaxed) {
            return Err("data load aborted after a worker failure".to_owned());
        }
        let sql_data = prdb_engine::client_sql::encode_sql_batch_data(
            schema,
            &prdb_engine::copy_client::build_copy_sql(table, columns),
        )
        .map_err(|e| e.to_string())?;
        sender
            .send(LoadWorkItem::Copy {
                table,
                sql_data,
                copy_rows,
                row_count,
            })
            .map_err(|_| "load worker pool closed unexpectedly".to_owned())
    };
    let result: Result<(), String> = (|| {
        let (warehouses, items, h_orders) = dataset_sizes(cfg.size_gb, cfg.oltp_threads);
        let lineitems_per_order = LINEITEMS_PER_ORDER;
        let total_lineitems = h_orders * lineitems_per_order;
        println!(
            "prdb-bench: sizing load for {:.2} GB -> {warehouses} warehouses, {items} items, {h_orders} orders, {total_lineitems} lineitems (~{:.2} GB estimated, approximate)",
            cfg.size_gb,
            total_lineitems as f64 * LINEITEM_ROW_BYTES as f64 / (1024.0 * 1024.0 * 1024.0)
        );

        // region/nation/warehouse/district are single-row-per-statement INSERTs,
        // flushed in <=60-statement/<=60KB chunks like item/h_orders/lineitem
        // below. warehouses now scales with the requested --size-gb (see
        // dataset_sizes), so this can no longer be sent as one unbounded batch:
        // doing so already silently overflowed MAX_SQL_BYTES (65,536 bytes, see
        // engine/src/client_sql.rs) for any multi-GB target.
        let mut sql = String::with_capacity(64 * 1024);
        let mut stmt_count = 0usize;
        let flush_if_needed =
            |sql: &mut String, stmt_count: &mut usize, stmt: &str| -> Result<(), String> {
                if !sql.is_empty() && sql.len() + stmt.len() > 60_000 {
                    load_batch(sql)?;
                    sql.clear();
                    *stmt_count = 0;
                }
                sql.push_str(stmt);
                *stmt_count += 1;
                if *stmt_count >= 60 {
                    load_batch(sql)?;
                    sql.clear();
                    *stmt_count = 0;
                }
                Ok(())
            };
        for r in 0..5 {
            flush_if_needed(
                &mut sql,
                &mut stmt_count,
                &format!("INSERT INTO region VALUES ({r}, 'REGION_{r}');\n"),
            )?;
        }
        for n in 0..25 {
            flush_if_needed(
                &mut sql,
                &mut stmt_count,
                &format!(
                    "INSERT INTO nation VALUES ({n}, 'NATION_{n}', {});\n",
                    n % 5
                ),
            )?;
        }
        for w in 1..=warehouses {
            flush_if_needed(
                &mut sql,
                &mut stmt_count,
                &format!("INSERT INTO warehouse VALUES ({w}, 'WH_{w}', 300000.00, 0.0500);\n"),
            )?;
            for d in 1..=10 {
                flush_if_needed(
                    &mut sql,
                    &mut stmt_count,
                    &format!(
                        "INSERT INTO district VALUES ({d}, {w}, 'DIST_{w}_{d}', 30000.00, 3001);\n"
                    ),
                )?;
            }
        }
        if !sql.is_empty() {
            load_batch(&sql)?;
            sql.clear();
        }

        // Load item/h_orders/lineitem via COPY instead of literal INSERT
        // text: one chunk of up to `effective_batch_rows` rows is encoded as
        // a CPY1 payload (see copy_rows.rs) and submitted as a single
        // autocommit COPY invocation, with no per-row SQL parsing and no
        // 60-statement/60KB SQL-text batch cap to respect.
        use prdb_engine::transaction::InsertInput;
        use prdb_engine::tuple::{ColumnSchema, ScalarType, ScalarValue};
        // Isolates CPY1 encode time from the upload+commit time already
        // broken out by `copy_client::run_copy_chunk_observed`'s
        // `CopyAttempt` observer, so --copy-timings can show whether
        // single-threaded chunk encoding (this always runs on the data-
        // generation thread, never on a --load-threads worker) is a
        // meaningful fraction of a large chunk's wall time.
        let encode_copy_chunk_timed = |table: &str,
                                       columns: &[ColumnSchema],
                                       chunk: &[Vec<InsertInput>]|
         -> Result<Vec<u8>, String> {
            let t0 = Instant::now();
            let encoded = prdb_engine::copy_client::encode_copy_chunk(columns, chunk);
            if copy_timings {
                let encode_us = t0.elapsed().as_micros();
                let bytes = encoded.as_ref().map(Vec::len).unwrap_or(0);
                eprintln!(
                    "copy_encode table={table} rows={} bytes={bytes} encode_us={encode_us}",
                    chunk.len()
                );
            }
            encoded.map_err(|e| e.to_string())
        };
        let bulk_load_limits = prdb_engine::workload_profile::WorkloadProfileLimits::bulk_load();
        let effective_batch_rows = cfg
            .insert_batch_size
            .min(bulk_load_limits.copy_chunk_max_rows as usize)
            .max(1);
        if cfg.insert_batch_size as u64 > bulk_load_limits.copy_chunk_max_rows {
            println!(
                "prdb-bench: clamping --insert-batch-size {} to {} rows per COPY chunk",
                cfg.insert_batch_size, bulk_load_limits.copy_chunk_max_rows
            );
        }

        let decimal =
            |coefficient: i128| InsertInput::Value(Some(ScalarValue::Decimal(coefficient)));
        let text = |value: String| InsertInput::Value(Some(ScalarValue::Text(value)));
        let big_int = |value: i64| InsertInput::Value(Some(ScalarValue::BigInt(value)));

        let item_columns = [
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Text,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Decimal {
                    precision: 10,
                    scale: 2,
                },
                nullable: false,
            },
        ];
        let mut chunk: Vec<Vec<InsertInput>> = Vec::with_capacity(effective_batch_rows);
        for k in 1..=items {
            chunk.push(vec![
                big_int(k as i64),
                text(format!("ITEM_{k}")),
                decimal((1000 + (k % 100) * 100) as i128),
            ]);
            if chunk.len() >= effective_batch_rows || k == items {
                let copy_rows = encode_copy_chunk_timed("item", &item_columns, &chunk)?;
                load_copy_chunk(
                    "bench",
                    "item",
                    &["i_id", "i_name", "i_price"],
                    copy_rows,
                    chunk.len(),
                )?;
                chunk.clear();
            }
        }

        let h_orders_columns = [
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Text,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Decimal {
                    precision: 12,
                    scale: 2,
                },
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
        ];
        for k in 1..=h_orders {
            chunk.push(vec![
                big_int(k as i64),
                big_int(((k % 1000) + 1) as i64),
                text("O".to_owned()),
                decimal((10000 + (k % 500) * 100) as i128),
                big_int((19950101 + (k % 1000)) as i64),
            ]);
            if chunk.len() >= effective_batch_rows || k == h_orders {
                let copy_rows = encode_copy_chunk_timed("h_orders", &h_orders_columns, &chunk)?;
                load_copy_chunk(
                    "bench",
                    "h_orders",
                    &[
                        "o_orderkey",
                        "o_custkey",
                        "o_orderstatus",
                        "o_totalprice",
                        "o_orderdate",
                    ],
                    copy_rows,
                    chunk.len(),
                )?;
                chunk.clear();
            }
        }

        let lineitem_columns = [
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Decimal {
                    precision: 12,
                    scale: 2,
                },
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Decimal {
                    precision: 12,
                    scale: 2,
                },
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Decimal {
                    precision: 4,
                    scale: 2,
                },
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Decimal {
                    precision: 4,
                    scale: 2,
                },
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Text,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::Text,
                nullable: false,
            },
            ColumnSchema {
                scalar_type: ScalarType::BigInt,
                nullable: false,
            },
        ];
        for idx in 0..total_lineitems {
            let k = (idx / lineitems_per_order) + 1;
            let l = (idx % lineitems_per_order) + 1;
            chunk.push(vec![
                big_int(k as i64),
                big_int((((k + l) % items) + 1) as i64),
                big_int((((k + l) % 100) + 1) as i64),
                big_int(l as i64),
                decimal((l * 500) as i128),
                decimal((l * 10000) as i128),
                decimal(5),
                decimal(8),
                text("N".to_owned()),
                text("O".to_owned()),
                big_int((19950201 + (k % 1000)) as i64),
            ]);
            if chunk.len() >= effective_batch_rows || idx + 1 == total_lineitems {
                let copy_rows = encode_copy_chunk_timed("lineitem", &lineitem_columns, &chunk)?;
                load_copy_chunk(
                    "bench",
                    "lineitem",
                    &[
                        "l_orderkey",
                        "l_partkey",
                        "l_suppkey",
                        "l_linenumber",
                        "l_quantity",
                        "l_extendedprice",
                        "l_discount",
                        "l_tax",
                        "l_returnflag",
                        "l_linestatus",
                        "l_shipdate",
                    ],
                    copy_rows,
                    chunk.len(),
                )?;
                chunk.clear();
            }
        }
        Ok(())
    })();
    drop(sender);
    for worker in workers {
        let _ = worker.join();
    }
    if let Some(message) = first_error.lock().unwrap().clone() {
        return Err(message);
    }
    result
}

/// Eagerly collect committed-row-population statistics for tables just
/// loaded via COPY, instead of waiting for the background
/// statistics-maintenance tick (every 900s) to reach them in its
/// round-robin cursor. Best-effort: a failure here is logged but does not
/// fail the load, since item/h_orders/lineitem are already durably
/// committed regardless.
fn refresh_copy_loaded_table_statistics(
    cfg: &ProvisionConfig,
    address: &std::net::SocketAddr,
    tables: &[&str],
) {
    use prdb_engine::client_credentials::read_client_credentials;
    use prdb_engine::client_submit::AdminClient;

    let mut admin_creds = match read_client_credentials(&cfg.admin_credentials) {
        Ok(creds) => creds,
        Err(e) => {
            eprintln!("prdb-bench: failed to read admin credentials for statistics refresh: {e}");
            return;
        }
    };
    let mut admin = match AdminClient::connect_authenticated(
        *address,
        admin_creds.token_id,
        &mut admin_creds.token_secret,
    ) {
        Ok(admin) => admin,
        Err(e) => {
            eprintln!("prdb-bench: failed to connect for statistics refresh: {e}");
            return;
        }
    };
    for table in tables {
        if let Err(e) = admin.refresh_table_statistics("bench", table) {
            eprintln!("prdb-bench: failed to refresh statistics for bench.{table}: {e}");
        }
    }
}

#[derive(Default)]
struct QueryStats {
    latencies_us: Vec<u64>,
    errors: u64,
    logged_err: bool,
    drained: u64,
    connect_us: Vec<u64>,
    upload_us: Vec<u64>,
    receipt_sync_us: Vec<u64>,
    start_us: Vec<u64>,
}

#[derive(Default)]
struct MeasurementWindow(OnceLock<(Instant, Instant)>);

impl MeasurementWindow {
    fn is_finished(&self, now: Instant) -> bool {
        self.0.get().is_some_and(|&(_, end)| now >= end)
    }

    fn includes(&self, started: Instant) -> bool {
        self.0
            .get()
            .is_some_and(|&(begin, end)| begin <= started && started < end)
    }
}

struct QuerySample<'a> {
    name: &'a str,
    user: &'a str,
    workload: &'a str,
    sql: &'a [u8],
    started: Instant,
    finished: Instant,
    outcome: Result<
        (
            prdb_engine::client_sql_runner::AutocommitOutcome,
            prdb_engine::client_sql_runner::AutocommitTiming,
        ),
        String,
    >,
}

fn record_query_sample(
    stats: &Mutex<BTreeMap<String, QueryStats>>,
    logger: &QueryLogger,
    window: &MeasurementWindow,
    sample: QuerySample<'_>,
) -> bool {
    let QuerySample {
        name,
        user,
        workload,
        sql,
        started,
        finished,
        outcome,
    } = sample;
    let elapsed_us = finished.duration_since(started).as_micros() as u64;
    let measured = window.includes(started);
    let drained = window.is_finished(finished);
    let (outcome, timing) = match outcome {
        Ok((outcome, timing)) => (Ok(outcome), Some(timing)),
        Err(error) => (Err(error), None),
    };
    let result = autocommit_result(outcome);
    if let Ok(mut log) = logger.lock() {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_millis());
        let status = if result.is_ok() { "OK" } else { "ERR" };
        let _ = write!(
            log,
            "[{ts_ms}] phase={name} user={user} workload={workload} status={status} elapsed_ms={:.3} measured={measured} drained={drained}",
            elapsed_us as f64 / 1000.0
        );
        if let Some(timing) = &timing {
            let _ = write!(
                log,
                " connect_us={} upload_us={} receipt_sync_us={} start_and_drain_us={} invocation_ids=",
                timing.connect_and_auth.as_micros(),
                timing.upload_and_seal.as_micros(),
                timing.receipt_sync.as_micros(),
                timing.start_and_drain.as_micros()
            );
            for (index, id) in timing.invocation_ids().iter().enumerate() {
                let separator = if index == 0 { "" } else { "," };
                let _ = write!(log, "{separator}{:032x}", u128::from_be_bytes(*id));
            }
        }
        let _ = writeln!(log, "\n{}", String::from_utf8_lossy(sql));
        let _ = log.flush();
    }
    let mut stats = stats.lock().unwrap();
    let entry = stats.entry(name.to_owned()).or_default();
    if let Err(error) = &result {
        if !entry.logged_err {
            entry.logged_err = true;
            eprintln!("prdb-bench: first error for {name}: {error}");
        }
    }
    if measured {
        entry.drained += u64::from(drained);
        if result.is_ok() {
            entry.latencies_us.push(elapsed_us);
            if let Some(timing) = timing {
                entry
                    .connect_us
                    .push(timing.connect_and_auth.as_micros() as u64);
                entry
                    .upload_us
                    .push(timing.upload_and_seal.as_micros() as u64);
                entry
                    .receipt_sync_us
                    .push(timing.receipt_sync.as_micros() as u64);
                entry
                    .start_us
                    .push(timing.start_and_drain.as_micros() as u64);
            }
        } else {
            entry.errors += 1;
        }
    }
    result.is_ok()
}

/// Collapse the runner's outcome variants into the `Ok(())`/`Err(reason)`
/// shape the existing stats/logging code already expects, matching the
/// success criteria `prdb-client interactive-sql` used to enforce via its
/// process exit status (only a fully committed, result-intact package counts
/// as success).
fn autocommit_result(
    outcome: Result<prdb_engine::client_sql_runner::AutocommitOutcome, String>,
) -> Result<(), String> {
    use prdb_engine::client_sql_runner::AutocommitOutcome;
    match outcome {
        Ok(AutocommitOutcome::Completed) => Ok(()),
        Ok(AutocommitOutcome::ResultLost) => Err("package result was lost".to_owned()),
        Ok(AutocommitOutcome::Failed(reason)) if reason.is_empty() => {
            Err("package failed".to_owned())
        }
        Ok(AutocommitOutcome::Failed(reason)) => Err(format!("package failed: {reason}")),
        Ok(AutocommitOutcome::Conflict) => {
            Err("package failed: conflict (exhausted retries)".to_owned())
        }
        Ok(AutocommitOutcome::Unknown) => Err("package outcome unknown".to_owned()),
        Err(e) => Err(e),
    }
}

/// Cumulative service counters. A before/after pair includes warmup and drain;
/// concurrent traffic against this instance also contributes.
type CommitHistograms = [[u64; 6]; 2];

fn read_commit_histograms(
    admin_credentials: &Path,
    address: std::net::SocketAddr,
) -> Result<CommitHistograms, String> {
    use prdb_engine::client_credentials::read_client_credentials;
    use prdb_engine::client_submit::AdminClient;

    let mut credentials =
        read_client_credentials(admin_credentials).map_err(|error| error.to_string())?;
    let mut admin = AdminClient::connect_authenticated(
        address,
        credentials.token_id,
        &mut credentials.token_secret,
    )
    .map_err(|error| error.to_string())?;
    let page = admin
        .list_runtime_invocations_page(1, None)
        .map_err(|error| error.to_string())?;
    Ok([
        page.invocation_commit_latency_buckets,
        page.invocation_redb_write_acquisition_buckets,
    ])
}

fn commit_histogram_delta(
    before: CommitHistograms,
    after: CommitHistograms,
) -> Option<CommitHistograms> {
    let mut delta = [[0; 6]; 2];
    for (family, (previous, current)) in delta.iter_mut().zip(before.into_iter().zip(after)) {
        for (bucket, (a, b)) in family.iter_mut().zip(previous.into_iter().zip(current)) {
            *bucket = b.checked_sub(a)?;
        }
    }
    Some(delta)
}

fn print_commit_histogram_delta(
    before: Result<CommitHistograms, String>,
    after: Result<CommitHistograms, String>,
) {
    match before.and_then(|before| {
        commit_histogram_delta(before, after?)
            .ok_or_else(|| "server counters decreased during the run".to_owned())
    }) {
        Ok([commit, acquisition]) => {
            println!(
                "\nEngine commit-latency histogram delta, including warmup and drain (<=1ms <=5ms <=10ms <=50ms <=100ms >100ms):"
            );
            println!("  commit_latency:           {commit:?}");
            println!("  redb_write_acquisition:   {acquisition:?}");
        }
        Err(error) => eprintln!("prdb-bench: engine histogram delta unavailable: {error}"),
    }
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Print a client-side phase's p50/p95/p99, in
/// microseconds (these durations are too short for the millisecond-rounded
/// columns the main table uses).
fn print_phase_breakdown(samples_us: &mut [u64], label: &str) {
    samples_us.sort_unstable();
    let p50 = percentile(samples_us, 0.50);
    let p95 = percentile(samples_us, 0.95);
    let p99 = percentile(samples_us, 0.99);
    println!("  phase {label:<14} p50={p50:>8}us p95={p95:>8}us p99={p99:>8}us");
}

type QueryFiles = Vec<(&'static str, PathBuf)>;

fn write_query_files(dir: &Path) -> Result<(QueryFiles, QueryFiles), String> {
    let oltp_queries = vec![
        (
            "tpcc_new_order_read",
            "SELECT i_id, i_name, i_price FROM item WHERE i_id = 1 LIMIT 1;\n",
        ),
        (
            "tpcc_payment_update",
            "UPDATE warehouse SET w_ytd = w_ytd + 10.00 WHERE w_id = 1;\n",
        ),
        (
            "tpcc_order_status",
            "SELECT d_id, d_w_id, d_next_o_id FROM district WHERE d_w_id = 1 LIMIT 10;\n",
        ),
    ];
    let olap_queries = vec![
        (
            "tpch_q1_agg",
            "SELECT l_returnflag, l_linestatus, COUNT(*), SUM(l_quantity), AVG(l_extendedprice) \
             FROM lineitem GROUP BY l_returnflag, l_linestatus ORDER BY l_returnflag ASC LIMIT 10;\n",
        ),
        (
            "tpch_q6_scan",
            "SELECT SUM(l_extendedprice) FROM lineitem WHERE l_discount >= 0.04 AND l_quantity <= 25.00;\n",
        ),
        (
            "tpch_q13_join",
            "SELECT o.o_orderkey, COUNT(*) FROM h_orders AS o \
             INNER JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey \
             GROUP BY o.o_orderkey ORDER BY o.o_orderkey ASC LIMIT 20;\n",
        ),
    ];

    let mut oltp_paths = Vec::new();
    for (name, sql) in oltp_queries {
        let p = dir.join(format!("{name}.sql"));
        fs::write(&p, sql).map_err(|e| format!("failed to write {}: {e}", p.display()))?;
        oltp_paths.push((name, p));
    }
    let mut olap_paths = Vec::new();
    for (name, sql) in olap_queries {
        let p = dir.join(format!("{name}.sql"));
        fs::write(&p, sql).map_err(|e| format!("failed to write {}: {e}", p.display()))?;
        olap_paths.push((name, p));
    }
    Ok((oltp_paths, olap_paths))
}

fn prepare_sdk_repo(repo_dir: &Path, release_dir: &Path) -> Result<(), String> {
    use prdb_engine::sdk_registry::SdkLibraryRepository;
    use std::collections::HashSet;

    let mut allowed = HashSet::new();
    allowed.insert("libc.so.6".to_owned());
    allowed.insert("libprdb_sql.so.1".to_owned());

    let repo = SdkLibraryRepository::open(
        repo_dir,
        "linux-x86_64".to_owned(),
        "x86_64-v1".to_owned(),
        "nixos-x86_64-glibc-2.42".to_owned(),
        allowed.clone(),
        1024 * 1024 * 1024,
        None,
    )
    .map_err(|e| format!("failed to open sdk repo: {e:?}"))?;

    let tmp_lib = repo_dir.join("tmp_libprdb_sql.so.1");
    fs::copy(release_dir.join("libprdb_sql.so.1"), &tmp_lib)
        .map_err(|e| format!("failed to copy libprdb_sql.so.1: {e}"))?;
    let _ = Command::new("patchelf")
        .arg("--remove-rpath")
        .arg(&tmp_lib)
        .output();
    let library =
        fs::read(&tmp_lib).map_err(|e| format!("failed to read libprdb_sql.so.1: {e}"))?;
    let _ = fs::remove_file(&tmp_lib);

    use sha2::{Digest, Sha256};
    let digest: String = Sha256::digest(&library)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let raw_meta = fs::read_to_string(release_dir.join("sdk-release.json"))
        .map_err(|e| format!("failed to read sdk-release.json: {e}"))?;
    // Replace the sha256 value in sdk-release.json with the patched library's digest
    let mut metadata = raw_meta.trim_end().to_owned();
    if let Some(pos) = metadata.find("\"sha256\":\"") {
        let start = pos + "\"sha256\":\"".len();
        if let Some(end_rel) = metadata[start..].find('"') {
            metadata.replace_range(start..start + end_rel, &digest);
        }
    }
    metadata.push('\n');

    repo.install(metadata.as_bytes(), &library, &allowed)
        .map_err(|e| {
            let dyn_info = prdb_engine::submission_manifest::decode_elf_dynamic_info(&library);
            format!("failed to install sdk release: {e:?} (dyn={dyn_info:?}, meta={metadata:?})")
        })?;
    Ok(())
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.len() == 4 && raw_args[1] == "--prepare-sdk-repo" {
        if let Err(e) = prepare_sdk_repo(Path::new(&raw_args[2]), Path::new(&raw_args[3])) {
            eprintln!("prdb-bench: {e}");
            std::process::exit(1);
        }
        return;
    }
    let result = match raw_args.get(1).map(String::as_str) {
        Some("provision") => run_provision(),
        Some("run-test") => run_test(),
        Some("wait-ready") => run_wait_ready(),
        Some("verify-load") if raw_args.len() == 4 => {
            verify_load(Path::new(&raw_args[2]), Path::new(&raw_args[3]))
                .map_err(|error| error.to_string())
        }
        Some("--help") | Some("-h") | None => {
            print_top_level_help();
            return;
        }
        Some(other) => Err(format!("invalid command '{other}'; see prdb-bench --help")),
    };
    if let Err(e) = result {
        eprintln!("prdb-bench: {e}");
        std::process::exit(1);
    }
}

fn print_top_level_help() {
    println!(
        "prdb-bench <subcommand> [options]\n\
         Subcommands:\n\
         \u{20}\u{20}provision   Provision schema/workload profiles and load data into --run-dir\n\
         \u{20}\u{20}run-test    Run the measurement workload against an already-provisioned --run-dir\n\
         \u{20}\u{20}wait-ready  Poll until the gateway can authenticate against its backend\n\
         \u{20}\u{20}verify-load INSTANCE_DIR RUN_DIR   Check durable benchmark row counts offline\n\
         Run `prdb-bench <subcommand> --help` for its options."
    );
}

fn verify_load(instance_dir: &Path, run_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use prdb_engine::bootstrap::ReadOnlyStorageInstance;
    use prdb_engine::catalog_index::{lookup_relation_id_by_name, lookup_schema_id_by_name};
    use redb::ReadableDatabase;
    use std::ops::Bound::Included;

    let (size_gb, oltp_threads) = read_provision_meta(run_dir)?;
    let (_, items, orders) = dataset_sizes(size_gb, oltp_threads);
    let instance = ReadOnlyStorageInstance::open(instance_dir)?;
    let snapshot = instance.database().begin_read()?;
    let bench = lookup_schema_id_by_name(&snapshot, "bench")?.ok_or("missing bench schema")?;
    let rows = snapshot.open_table(prdb_engine::schema::ROWS)?;
    let mut counts_match = true;
    for (table, expected) in [
        ("item", items),
        ("h_orders", orders),
        ("lineitem", orders * LINEITEMS_PER_ORDER),
    ] {
        let table_id = lookup_relation_id_by_name(&snapshot, bench, table)?
            .ok_or_else(|| format!("missing bench.{table}"))?;
        let mut first = [0; 32];
        first[..16].copy_from_slice(&table_id);
        let mut last = [u8::MAX; 32];
        last[..16].copy_from_slice(&table_id);
        let count = rows
            .range::<&[u8]>((Included(first.as_slice()), Included(last.as_slice())))?
            .try_fold(0, |count, entry| entry.map(|_| count + 1))?;
        println!("{table} rows={count} expected={expected}");
        counts_match &= count == expected;
    }
    if !counts_match {
        return Err("durable benchmark row counts differ from provisioned dataset".into());
    }
    Ok(())
}

/// Provision schema/workload profiles and load data into a persistent
/// `--run-dir`. Never deletes `--run-dir`; `run-test` can be invoked against
/// it repeatedly afterward without re-provisioning or re-loading.
fn run_provision() -> Result<(), String> {
    let cfg = parse_provision_args()?;
    let run_dir = cfg.run_dir.clone();
    let query_dir = run_dir.join("queries");
    let log_dir = run_dir.join("logs");
    fs::create_dir_all(&query_dir)
        .map_err(|e| format!("failed to create {}: {e}", query_dir.display()))?;
    fs::create_dir_all(&log_dir)
        .map_err(|e| format!("failed to create {}: {e}", log_dir.display()))?;
    let query_log_path = log_dir.join("queries.log");
    let query_log_file = File::create(&query_log_path)
        .map_err(|e| format!("failed to create {}: {e}", query_log_path.display()))?;
    let logger: QueryLogger = Arc::new(Mutex::new(BufWriter::new(query_log_file)));

    let oltp_creds = run_dir.join("oltp.creds");
    let olap_creds = run_dir.join("olap.creds");
    let micro_insert_creds = run_dir.join("micro_insert.creds");

    println!("prdb-bench: provisioning schema and workload profiles...");
    provision_profiles_and_schema(&cfg, &logger, &oltp_creds, &olap_creds, &micro_insert_creds)?;

    use prdb_engine::authorization::Operation;
    let load_scope = run_dir.join("load.scope");
    generate_scope(
        &cfg,
        &cfg.admin_credentials,
        &load_scope,
        &[
            "region",
            "nation",
            "warehouse",
            "district",
            "item",
            "h_orders",
            "lineitem",
        ],
        &[Operation::Insert],
        &[Operation::Insert],
    )?;

    println!(
        "prdb-bench: generating data for target size {:.2} GB...",
        cfg.size_gb
    );
    let load_started = Instant::now();
    generate_and_load_data(&cfg, &logger, &load_scope, &query_dir)?;
    println!(
        "prdb-bench: data load completed in {:?}",
        load_started.elapsed()
    );
    let address = cfg
        .address
        .parse()
        .map_err(|e| format!("invalid address: {e}"))?;
    let refresh_started = Instant::now();
    refresh_copy_loaded_table_statistics(&cfg, &address, &["item", "h_orders", "lineitem"]);
    println!(
        "prdb-bench: statistics refresh finished in {:?}",
        refresh_started.elapsed()
    );

    write_query_files(&query_dir)?;
    let oltp_scope = run_dir.join("oltp.scope");
    let olap_scope = run_dir.join("olap.scope");
    generate_scope(
        &cfg,
        &cfg.admin_credentials,
        &oltp_scope,
        &["item", "warehouse", "district"],
        &[Operation::Select, Operation::Update],
        &[Operation::Select, Operation::Update],
    )?;
    generate_scope(
        &cfg,
        &cfg.admin_credentials,
        &olap_scope,
        &["lineitem", "h_orders"],
        &[Operation::Select],
        &[Operation::Select],
    )?;
    let micro_insert_scope = run_dir.join("micro_insert.scope");
    generate_scope(
        &cfg,
        &cfg.admin_credentials,
        &micro_insert_scope,
        &["h_orders"],
        &[Operation::Insert],
        &[Operation::Insert],
    )?;

    write_provision_meta(&run_dir, cfg.size_gb, cfg.oltp_threads)?;
    println!(
        "prdb-bench: provisioning complete; run `prdb-bench run-test --run-dir {}` to measure",
        run_dir.display()
    );
    Ok(())
}

/// Run the OLTP/OLAP/micro-insert measurement workload against an
/// already-provisioned `--run-dir`, writing results into a fresh
/// `results/r<timestamp>/` subdirectory each call so repeated invocations
/// against the same loaded data never clobber each other.
fn run_test() -> Result<(), String> {
    let cfg = parse_run_test_args()?;
    let measure_length = Duration::from_secs(cfg.duration_secs);
    if Instant::now().checked_add(measure_length).is_none() {
        return Err("measurement duration too large".to_owned());
    }
    let run_dir = cfg.run_dir.clone();
    let query_dir = run_dir.join("queries");
    let oltp_creds = run_dir.join("oltp.creds");
    let olap_creds = run_dir.join("olap.creds");
    let micro_insert_creds = run_dir.join("micro_insert.creds");
    let oltp_scope = run_dir.join("oltp.scope");
    let olap_scope = run_dir.join("olap.scope");
    let micro_insert_scope = run_dir.join("micro_insert.scope");

    let (provisioned_size_gb, provisioned_oltp_threads) = read_provision_meta(&run_dir)?;
    let (provisioned_warehouses, _, _) =
        dataset_sizes(provisioned_size_gb, provisioned_oltp_threads);
    let oltp_threads = match cfg.oltp_threads {
        Some(v) if v > provisioned_warehouses => {
            return Err(format!(
                "--oltp-threads {v} exceeds the {provisioned_warehouses} warehouses this \
                 --run-dir contains ({}); use at most {provisioned_warehouses} OLTP threads, \
                 or provision a dataset with more warehouses",
                run_dir.join("provision.meta").display()
            ));
        }
        Some(v) => v,
        None => provisioned_oltp_threads,
    };

    let test_run_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_micros();
    let test_dir = run_dir.join("results").join(format!("r{test_run_id}"));
    fs::create_dir_all(&test_dir)
        .map_err(|e| format!("failed to create {}: {e}", test_dir.display()))?;
    let query_log_path = test_dir.join("queries.log");
    let query_log_file = File::create(&query_log_path)
        .map_err(|e| format!("failed to create {}: {e}", query_log_path.display()))?;
    let logger: QueryLogger = Arc::new(Mutex::new(BufWriter::new(query_log_file)));

    let (oltp_paths, olap_paths) = write_query_files(&query_dir)?;

    let stats: Arc<Mutex<BTreeMap<String, QueryStats>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let window = Arc::new(MeasurementWindow::default());
    let mut handles = Vec::new();

    let bench_address: std::net::SocketAddr = cfg
        .address
        .parse()
        .map_err(|e| format!("invalid --address {}: {e}", cfg.address))?;
    let histograms_before = read_commit_histograms(&cfg.admin_credentials, bench_address);

    if cfg.workload == WorkloadMode::Mixed || cfg.workload == WorkloadMode::Tpcc {
        let (warehouses, _, _) = dataset_sizes(provisioned_size_gb, oltp_threads);
        for tid in 0..oltp_threads {
            let creds = oltp_creds.clone();
            let scope = oltp_scope.clone();
            let w_id = (tid % warehouses) + 1;
            let pay_path = test_dir.join(format!("tpcc_payment_update_t{tid}.sql"));
            fs::write(
                &pay_path,
                format!("UPDATE warehouse SET w_ytd = w_ytd + 10.00 WHERE w_id = {w_id};\n"),
            )
            .map_err(|e| format!("failed to write {}: {e}", pay_path.display()))?;
            let mut queries = oltp_paths.clone();
            for (name, path) in &mut queries {
                if *name == "tpcc_payment_update" {
                    *path = pay_path.clone();
                }
            }
            let receipt_path = test_dir.join(format!("bench_oltp_receipt_t{tid}.receipt"));
            let stats_c = Arc::clone(&stats);
            let logger_c = Arc::clone(&logger);
            let window_c = Arc::clone(&window);

            handles.push(thread::spawn(move || {
                let credentials =
                    match prdb_engine::client_credentials::read_client_credentials(&creds) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("prdb-bench: failed to read oltp credentials: {e}");
                            return;
                        }
                    };
                let token_id = credentials.token_id;
                let token_secret = zeroize::Zeroizing::new(credentials.token_secret);
                let scope_bytes = fs::read(&scope).unwrap_or_default();
                let queries: Vec<(&str, Vec<u8>)> = queries
                    .iter()
                    .map(|(name, path)| (*name, fs::read(path).unwrap_or_default()))
                    .collect();
                let mut idx = 0usize;
                let mut persistent = None;
                while !window_c.is_finished(Instant::now()) {
                    let (qname, sql) = &queries[idx % queries.len()];
                    idx += 1;
                    let call_credentials = prdb_engine::client_protocol::ClientCredentials {
                        token_id,
                        token_secret: *token_secret,
                    };
                    let started = Instant::now();
                    if window_c.is_finished(started) {
                        break;
                    }
                    let outcome = prdb_engine::client_sql_runner::run_autocommit_sql_with_timing(
                        bench_address,
                        call_credentials,
                        "bench",
                        sql,
                        &scope_bytes,
                        &receipt_path,
                        &mut [],
                        60_000,
                        &mut persistent,
                    );
                    let finished = Instant::now();
                    if !record_query_sample(
                        &stats_c,
                        &logger_c,
                        &window_c,
                        QuerySample {
                            name: qname,
                            user: "bench_oltp_user",
                            workload: "operational",
                            sql: sql,
                            started,
                            finished,
                            outcome,
                        },
                    ) {
                        thread::sleep(WORKER_ERROR_BACKOFF);
                    }
                }
            }));
        }
    }

    if cfg.workload == WorkloadMode::Mixed || cfg.workload == WorkloadMode::Tpch {
        for tid in 0..cfg.olap_threads {
            let creds = olap_creds.clone();
            let scope = olap_scope.clone();
            let queries = olap_paths.clone();
            let receipt_path = test_dir.join(format!("bench_olap_receipt_t{tid}.receipt"));
            let stats_c = Arc::clone(&stats);
            let logger_c = Arc::clone(&logger);
            let window_c = Arc::clone(&window);

            handles.push(thread::spawn(move || {
                let credentials =
                    match prdb_engine::client_credentials::read_client_credentials(&creds) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("prdb-bench: failed to read olap credentials: {e}");
                            return;
                        }
                    };
                let token_id = credentials.token_id;
                let token_secret = zeroize::Zeroizing::new(credentials.token_secret);
                let scope_bytes = fs::read(&scope).unwrap_or_default();
                let queries: Vec<(&str, Vec<u8>)> = queries
                    .iter()
                    .map(|(name, path)| (*name, fs::read(path).unwrap_or_default()))
                    .collect();
                let mut idx = 0usize;
                let mut persistent = None;
                while !window_c.is_finished(Instant::now()) {
                    let (qname, sql) = &queries[idx % queries.len()];
                    idx += 1;
                    let call_credentials = prdb_engine::client_protocol::ClientCredentials {
                        token_id,
                        token_secret: *token_secret,
                    };
                    let started = Instant::now();
                    if window_c.is_finished(started) {
                        break;
                    }
                    let outcome = prdb_engine::client_sql_runner::run_autocommit_sql_with_timing(
                        bench_address,
                        call_credentials,
                        "bench",
                        sql,
                        &scope_bytes,
                        &receipt_path,
                        &mut [],
                        600_000,
                        &mut persistent,
                    );
                    let finished = Instant::now();
                    if !record_query_sample(
                        &stats_c,
                        &logger_c,
                        &window_c,
                        QuerySample {
                            name: qname,
                            user: "bench_olap_user",
                            workload: "analytical",
                            sql: sql,
                            started,
                            finished,
                            outcome,
                        },
                    ) {
                        thread::sleep(WORKER_ERROR_BACKOFF);
                    }
                }
            }));
        }
    }

    if cfg.workload == WorkloadMode::MicroInsert {
        let creds = micro_insert_creds.clone();
        let scope = micro_insert_scope.clone();
        let batch_rows = cfg.micro_insert_batch_rows;
        let receipt_path = test_dir.join("bench_micro_insert_receipt.receipt");
        let stats_c = Arc::clone(&stats);
        let logger_c = Arc::clone(&logger);
        let window_c = Arc::clone(&window);

        handles.push(thread::spawn(move || {
            let credentials = match prdb_engine::client_credentials::read_client_credentials(&creds)
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("prdb-bench: failed to read micro-insert credentials: {e}");
                    return;
                }
            };
            let token_id = credentials.token_id;
            let token_secret = zeroize::Zeroizing::new(credentials.token_secret);
            let scope_bytes = fs::read(&scope).unwrap_or_default();
            let qname = "micro_insert";
            // A key range well above anything --size-gb could plausibly
            // load, plus a per-run salt, so repeated runs against the same
            // (possibly --keep-data) database never collide on o_orderkey.
            let salt = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u64;
            let mut next_key: u64 = 10_000_000_000u64 + (salt % 1_000_000_000);
            let mut persistent = None;
            while !window_c.is_finished(Instant::now()) {
                let mut sql = String::from("INSERT INTO h_orders VALUES ");
                for row in 0..batch_rows {
                    if row > 0 {
                        sql.push_str(", ");
                    }
                    sql.push_str(&format!(
                        "({next_key}, {}, 'O', {:.2}, {})",
                        (next_key % 1000) + 1,
                        100.0 + (next_key % 500) as f64,
                        19950101 + (next_key % 1000),
                    ));
                    next_key += 1;
                }
                sql.push_str(";\n");
                let call_credentials = prdb_engine::client_protocol::ClientCredentials {
                    token_id,
                    token_secret: *token_secret,
                };
                let started = Instant::now();
                if window_c.is_finished(started) {
                    break;
                }
                let outcome = prdb_engine::client_sql_runner::run_autocommit_sql_with_timing(
                    bench_address,
                    call_credentials,
                    "bench",
                    sql.as_bytes(),
                    &scope_bytes,
                    &receipt_path,
                    &mut [],
                    60_000,
                    &mut persistent,
                );
                let finished = Instant::now();
                if !record_query_sample(
                    &stats_c,
                    &logger_c,
                    &window_c,
                    QuerySample {
                        name: qname,
                        user: "bench_micro_insert_user",
                        workload: "operational",
                        sql: sql.as_bytes(),
                        started,
                        finished,
                        outcome,
                    },
                ) {
                    thread::sleep(WORKER_ERROR_BACKOFF);
                }
            }
        }));
    }

    println!("prdb-bench: warming up for {}s...", cfg.warmup_secs);
    thread::sleep(Duration::from_secs(cfg.warmup_secs));
    let measure_start = Instant::now();
    let measure_end = measure_start
        .checked_add(measure_length)
        .ok_or("measurement duration too large")?;
    window
        .0
        .set((measure_start, measure_end))
        .expect("set once");
    println!("prdb-bench: measuring for {}s...", cfg.duration_secs);
    thread::sleep(measure_end.saturating_duration_since(Instant::now()));

    for h in handles {
        let _ = h.join();
    }

    let histograms_after = read_commit_histograms(&cfg.admin_credentials, bench_address);
    let mut map = stats.lock().unwrap();
    println!(
        "\n{:<24} {:>8} {:>8} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Query", "Count", "Errors", "Min(ms)", "p50(ms)", "p95(ms)", "p99(ms)", "Max(ms)"
    );
    let mut json_entries = Vec::new();
    for (name, st) in map.iter_mut() {
        st.latencies_us.sort_unstable();
        let cnt = st.latencies_us.len();
        let min = st.latencies_us.first().copied().unwrap_or(0) as f64 / 1000.0;
        let p50 = percentile(&st.latencies_us, 0.50) as f64 / 1000.0;
        let p95 = percentile(&st.latencies_us, 0.95) as f64 / 1000.0;
        let p99 = percentile(&st.latencies_us, 0.99) as f64 / 1000.0;
        let max = st.latencies_us.last().copied().unwrap_or(0) as f64 / 1000.0;
        println!(
            "{:<24} {:>8} {:>8} {:>8} {:>10.2} {:>10.2} {:>10.2} {:>10.2} {:>10.2}",
            name, cnt, st.errors, st.drained, min, p50, p95, p99, max
        );
        json_entries.push(format!(
            "  \"{name}\": {{\"count\": {cnt}, \"errors\": {}, \"drained\": {}, \"min_ms\": {min:.3}, \"p50_ms\": {p50:.3}, \"p95_ms\": {p95:.3}, \"p99_ms\": {p99:.3}, \"max_ms\": {max:.3}}}",
            st.errors, st.drained
        ));
        if !st.connect_us.is_empty() {
            print_phase_breakdown(&mut st.connect_us, "connect+auth");
            print_phase_breakdown(&mut st.upload_us, "upload+seal");
            print_phase_breakdown(&mut st.receipt_sync_us, "receipt sync");
            print_phase_breakdown(&mut st.start_us, "start+drain");
        }
    }

    print_commit_histogram_delta(histograms_before, histograms_after);

    let results_path = test_dir.join("results.json");
    let mut f = File::create(&results_path).map_err(|e| e.to_string())?;
    writeln!(f, "{{\n{}\n}}", json_entries.join(",\n")).map_err(|e| e.to_string())?;
    println!("\nResults written to {}", results_path.display());
    println!("Query log written to {}", query_log_path.display());

    Ok(())
}

#[cfg(test)]
mod measurement_tests {
    use super::*;

    #[test]
    fn measurement_membership_uses_dispatch_time_and_excludes_end() {
        let window = MeasurementWindow::default();
        let warmup = Instant::now();
        let begin = warmup + Duration::from_secs(5);
        let end = begin + Duration::from_secs(60);
        assert!(!window.includes(warmup));
        window.0.set((begin, end)).unwrap();
        assert!(!window.includes(warmup));
        assert!(window.includes(begin));
        assert!(window.includes(end - Duration::from_nanos(1)));
        assert!(!window.includes(end));
        assert!(window.is_finished(end));
    }

    #[test]
    fn cumulative_histograms_preserve_families_and_reject_a_reset() {
        let before = [[2, 1, 0, 0, 0, 0], [0, 1, 2, 0, 0, 0]];
        let after = [[3, 5, 0, 0, 0, 0], [0, 1, 9, 0, 0, 0]];
        assert_eq!(
            commit_histogram_delta(before, after),
            Some([[1, 4, 0, 0, 0, 0], [0, 0, 7, 0, 0, 0]])
        );
        assert_eq!(commit_histogram_delta(after, before), None);
    }
}
