#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# Sniff the sizing-relevant flags prdb-bench will receive (without consuming
# them -- they are still forwarded to prdb-bench verbatim via "$@" below), so
# the supervisor/gateway launch flags can be sized for the actual workload
# instead of using fixed literals regardless of --size-gb/concurrency.
BENCH_SIZE_GB="5.0"
BENCH_OLTP_THREADS="4"
BENCH_OLAP_THREADS="2"
bench_args=("$@")
for ((i = 0; i < ${#bench_args[@]}; i++)); do
    case "${bench_args[$i]}" in
        --size-gb) BENCH_SIZE_GB="${bench_args[$((i + 1))]:-$BENCH_SIZE_GB}" ;;
        --oltp-threads) BENCH_OLTP_THREADS="${bench_args[$((i + 1))]:-$BENCH_OLTP_THREADS}" ;;
        --olap-threads) BENCH_OLAP_THREADS="${bench_args[$((i + 1))]:-$BENCH_OLAP_THREADS}" ;;
    esac
done
BENCH_CONCURRENCY=$((BENCH_OLTP_THREADS + BENCH_OLAP_THREADS))

# Illustrative starting formulas -- tune against real runs, not exact science.
PREWARM_POOL_SIZE=$((BENCH_CONCURRENCY + 2))
if [ "$PREWARM_POOL_SIZE" -gt 64 ]; then PREWARM_POOL_SIZE=64; fi

CPU_QUOTA_US=$((BENCH_CONCURRENCY * 150000))
if [ "$CPU_QUOTA_US" -lt 800000 ]; then CPU_QUOTA_US=800000; fi

MAX_ACTIVE=$((BENCH_CONCURRENCY * 8))
if [ "$MAX_ACTIVE" -lt 128 ]; then MAX_ACTIVE=128; fi

MEMORY_MAX_BYTES=$(awk -v size_gb="$BENCH_SIZE_GB" -v concurrency="$BENCH_CONCURRENCY" 'BEGIN {
    base = 8589934592;
    scaled = size_gb * 2 * 1073741824 + concurrency * 268435456;
    printf "%d\n", (scaled > base) ? scaled : base;
}')

# Both procs poll for new connections with a hand-rolled sleep loop instead of
# blocking accept(); a low interval keeps that poll from adding a per-query
# latency tax. The supervisor's own default (50ms) is far higher than the
# gateway's (10ms), so it dominates unless lowered explicitly.
ACCEPT_POLL_INTERVAL_MS="1"

BENCH_ROOT="${PRDB_BENCH_ROOT:-$HOME/tmp/prdb-bench}"
RUN_DIR="$BENCH_ROOT/runs/r$(date +%s)"
mkdir -p "$BENCH_ROOT/t" "$RUN_DIR/spill" "$RUN_DIR/logs" "$RUN_DIR/queries" "$RUN_DIR/sdk-repo"
chmod 0700 "$RUN_DIR" "$RUN_DIR/spill" "$RUN_DIR/logs"

if [ ! -e "$HOME/t" ] && [ ! -L "$HOME/t" ]; then
    ln -s "$BENCH_ROOT/t" "$HOME/t"
fi
export TMPDIR="$HOME/t"

echo "Building release binaries..."
cargo build --release --workspace --locked

BIN_DIR="$REPO_ROOT/target/release"
PROFILE_DIR="$REPO_ROOT/target/release-profile"
ADMIN_CREDS="$RUN_DIR/admin.creds"
SERVICE_SOCK="$TMPDIR/prdb-bench-$$.sock"
GW_PORT="${PRDB_BENCH_PORT:-15432}"
GW_ADDR="127.0.0.1:$GW_PORT"

echo "Preparing SDK repository..."
"$BIN_DIR/prdb-bench" --prepare-sdk-repo "$RUN_DIR/sdk-repo" "$PROFILE_DIR/sdk/releases/linux-x86_64/x86_64-v1/nixos-x86_64-glibc-2.42/sdk-1-abis1"

echo "Initializing database instance in $RUN_DIR/data..."
rm -rf "$RUN_DIR/data"
"$BIN_DIR/prdb-init" \
    --instance-dir "$RUN_DIR/data" \
    --administrator admin \
    --credential-file "$ADMIN_CREDS" \
    --expires-in-seconds 86400

SUP_PID=""
GW_PID=""
SUP_UNIT="prdb-bench-sup-$$.service"
cleanup() {
    if [ -n "$GW_PID" ]; then kill "$GW_PID" 2>/dev/null || true; fi
    systemctl --user stop "$SUP_UNIT" 2>/dev/null || true
    if [ -n "$SUP_PID" ]; then kill "$SUP_PID" 2>/dev/null || true; fi
    rm -f "$SERVICE_SOCK"
}
trap cleanup EXIT

RUNTIME_ARGS=()
while IFS= read -r lib_path; do
    [ -n "$lib_path" ] && RUNTIME_ARGS+=(--runtime-read-execute "$lib_path")
done < <(ldd "$BIN_DIR/prdb-executor" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u)

echo "Starting prdb-supervisor under delegated cgroup..."
systemd-run --user --pipe --collect \
    --unit="$SUP_UNIT" --slice=prdb-tests.slice \
    --property='Delegate=cpu memory pids' --property="WorkingDirectory=$REPO_ROOT" \
    --property='LimitNOFILE=524288' \
    "$REPO_ROOT/engine/tools/with_delegated_cgroup.sh" \
    sh -c 'exec "$1" "${@:2}" --cgroup-parent "$PRDB_TEST_CGROUP_PARENT"' _ \
    "$BIN_DIR/prdb-supervisor" \
        --instance-dir "$RUN_DIR/data" \
        --service-socket "$SERVICE_SOCK" \
        --gateway-uid "$(id -u)" \
        --executor "$BIN_DIR/prdb-executor" \
        --optimizer "$BIN_DIR/prdb-optimizer" \
        --scratch-parent "$RUN_DIR/logs" \
        --spill-parent "$RUN_DIR/spill" \
        --spill-max-bytes 34359738368 \
        --spill-max-io-bytes 137438953472 \
        --spill-max-streams 128 \
        --spill-max-operations 1048576 \
        --spill-max-response-bytes 1048576 \
        --spill-max-service-bytes 68719476736 \
        --runtime-profile nixos-x86_64-glibc-2.42 \
        --cpu-baseline x86_64-v1 \
        --allowed-dependency libc.so.6 \
        --allowed-dependency libprdb_sql.so.1 \
        --sdk-repository-dir "$RUN_DIR/sdk-repo" \
        --sdk-repository-max-bytes 1073741824 \
        --default-sdk-release 1 \
        "${RUNTIME_ARGS[@]}" \
        --retention-seconds 3600 \
        --max-rows 1000000 \
        --max-bytes 268435456 \
        --max-total-result-bytes 2147483648 \
        --max-invocation-scan-work 5000000000 \
        --max-principal-reservations 256 \
        --max-pending-submissions 256 \
        --max-active-invocations "$MAX_ACTIVE" \
        --max-active-per-principal "$MAX_ACTIVE" \
        --max-storage-active-snapshots 128 \
        --cpu-quota-us "$CPU_QUOTA_US" \
        --cpu-period-us 100000 \
        --memory-max-bytes "$MEMORY_MAX_BYTES" \
        --max-processes 256 \
        --prewarm-pool-size "$PREWARM_POOL_SIZE" \
        --accept-poll-interval-ms "$ACCEPT_POLL_INTERVAL_MS" &
SUP_PID=$!

for _ in $(seq 1 30); do
    if [ -S "$SERVICE_SOCK" ]; then break; fi
    sleep 0.5
done

echo "Starting prdb-gateway on $GW_ADDR..."
"$BIN_DIR/prdb-gateway" \
    --bind "$GW_ADDR" \
    --service-socket "$SERVICE_SOCK" \
    --service-uid "$(id -u)" \
    --connections-per-ip 10000 \
    --auth-failures-per-ip 256 \
    --workers 64 \
    --queue-capacity 256 \
    --idle-timeout-ms 600000 \
    --accept-poll-interval-ms "$ACCEPT_POLL_INTERVAL_MS" \
    --max-total-result-bytes 2147483648 &
GW_PID=$!
sleep 1

echo "Running prdb-bench..."
"$BIN_DIR/prdb-bench" \
    --address "$GW_ADDR" \
    --admin-credentials "$ADMIN_CREDS" \
    --prdb-client "$BIN_DIR/prdb-client" \
    --run-dir "$RUN_DIR" \
    "$@"
