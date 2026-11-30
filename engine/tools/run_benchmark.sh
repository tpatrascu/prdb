#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

PROG="run_benchmark.sh"

usage() {
    cat <<'EOF'
Manage named PRDB benchmark instances: provision schema/data once, then
measure against the same loaded instance as many times as needed.

Usage:
  run_benchmark.sh start NAME [--size-gb N] [--port N] [--oltp-threads N]
                              [--olap-threads N] [--administrator NAME]
                              [--runtime-profile NAME] [--cpu-baseline NAME]
                              [--expires-in-seconds N]
  run_benchmark.sh stop NAME
  run_benchmark.sh update NAME
  run_benchmark.sh delete NAME [--keep-data] [--yes]
  run_benchmark.sh list
  run_benchmark.sh provision NAME [--size-gb N] [--oltp-threads N]
                                  [--insert-batch-size N] [--load-threads N]
  run_benchmark.sh run-test NAME [--workload mixed|tpcc|tpch|micro-insert]
                                 [--oltp-threads N] [--olap-threads N]
                                 [--duration-secs N] [--warmup-secs N]
                                 [--micro-insert-batch-rows N]

start      Install (first time) or start an existing benchmark instance.
           --size-gb/--oltp-threads/--olap-threads only size the supervisor's
           process-level resource limits (memory, cpu, scan-work budgets);
           pass the same values again to `provision` to size the dataset.
stop       Stop the instance's processes without deleting anything.
update     Rebuild release binaries, redeploy them to this instance only
           (every other instance is unaffected), and restart.
delete     Stop and permanently remove the instance (see
           contrib/remove-user-instance.sh --help for --keep-data/--yes).
list       Show every installed benchmark instance: name, port, running
           state, provisioned size/state.
provision  Create schema/workload profiles and load TPC-C/TPC-H-style data
           into the instance. Only needs to run once per instance (or again
           after `delete`); never deletes previously loaded data.
run-test   Run the OLTP/OLAP/micro-insert measurement workload against an
           already-provisioned instance. Safe to run repeatedly -- each
           call writes its own timestamped results without touching the
           loaded data.

All instance state (database, binaries, credentials, systemd units) lives
under $HOME (~/.local/state/prdb/instances/bench-NAME, ~/.config/...), never
inside this repo checkout.
EOF
}

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 2; }

state_root_for() { printf '%s/.local/state/prdb/instances/bench-%s' "$HOME" "$1"; }
unit_root_dir() { printf '%s/.config/systemd/user' "$HOME"; }
supervisor_unit_for() { printf 'prdb-bench-%s-supervisor.service' "$1"; }
gateway_unit_for() { printf 'prdb-bench-%s-gateway.service' "$1"; }

instance_installed() {
    [[ -e "$(unit_root_dir)/$(gateway_unit_for "$1")" ]]
}

require_name() {
    [[ -n "$1" ]] || die "$2 requires NAME"
}

require_installed() {
    instance_installed "$1" || die "instance '$1' is not installed (use '$PROG start $1' first)"
}

# Reads bench-meta.env for NAME into the caller's PORT/ADMIN_CREDENTIALS/
# RUN_DIR/SIZE_GB/OLTP_THREADS/PROVISIONED/PROVISIONED_AT variables. Callers
# invoke this once per command (not in a loop), so leaking those names into
# the caller's scope is intentional and harmless.
load_meta() {
    local name=$1
    local state_root meta
    state_root=$(state_root_for "$name")
    meta="$state_root/bench-meta.env"
    [[ -f "$meta" ]] || die "missing instance metadata: $meta"
    # shellcheck disable=SC1090
    source "$meta"
    EXEC_ROOT="$state_root/bin"
    META_PATH="$meta"
}

cmd_start() {
    local name= port=15432 size_gb=5.0 oltp_threads=4 olap_threads=2
    local administrator=admin runtime_profile=nixos-x86_64-glibc-2.42 cpu_baseline=x86_64-v1
    local expires=
    while (($#)); do
        case "$1" in
            --size-gb) size_gb=$2; shift 2;;
            --port) port=$2; shift 2;;
            --oltp-threads) oltp_threads=$2; shift 2;;
            --olap-threads) olap_threads=$2; shift 2;;
            --administrator) administrator=$2; shift 2;;
            --runtime-profile) runtime_profile=$2; shift 2;;
            --cpu-baseline) cpu_baseline=$2; shift 2;;
            --expires-in-seconds) expires=$2; shift 2;;
            --help|-h) usage; return 0;;
            -*) die "unknown option: $1";;
            *) if [[ -z "$name" ]]; then name=$1; shift; else die "unexpected argument: $1"; fi;;
        esac
    done
    require_name "$name" start

    local supervisor_unit gateway_unit
    supervisor_unit=$(supervisor_unit_for "$name")
    gateway_unit=$(gateway_unit_for "$name")

    if instance_installed "$name"; then
        if systemctl --user is-active --quiet "$gateway_unit"; then
            echo "$PROG: instance '$name' is already running"
            return 0
        fi
        echo "$PROG: starting existing instance '$name'..."
        systemctl --user start "$supervisor_unit"
        systemctl --user start "$gateway_unit"
        echo "$PROG: instance '$name' started"
        return 0
    fi

    echo "$PROG: building release binaries..."
    cargo build --release --workspace --locked

    local bin_dir="$REPO_ROOT/target/release"
    local -a runtime_args=()
    while IFS= read -r lib_path; do
        [[ -n "$lib_path" ]] && runtime_args+=(--runtime-read-execute "$lib_path")
    done < <(ldd "$bin_dir/prdb-executor" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u)

    local -a install_args=(
        --name "bench-$name" --port "$port" --administrator "$administrator"
        --runtime-profile "$runtime_profile" --cpu-baseline "$cpu_baseline"
        --size-gb "$size_gb" --oltp-threads "$oltp_threads" --olap-threads "$olap_threads"
    )
    [[ -z "$expires" ]] || install_args+=(--expires-in-seconds "$expires")
    install_args+=("${runtime_args[@]}")

    echo "$PROG: installing benchmark instance '$name'..."
    "$REPO_ROOT/contrib/install-benchmark-instance.sh" "${install_args[@]}"
}

cmd_stop() {
    local name=${1:-}
    require_name "$name" stop
    require_installed "$name"
    systemctl --user stop "$(gateway_unit_for "$name")" "$(supervisor_unit_for "$name")"
    echo "$PROG: instance '$name' stopped"
}

cmd_update() {
    local name=${1:-}
    require_name "$name" update
    require_installed "$name"

    local state_root exec_root
    state_root=$(state_root_for "$name")
    exec_root="$state_root/bin"
    local supervisor_unit gateway_unit
    supervisor_unit=$(supervisor_unit_for "$name")
    gateway_unit=$(gateway_unit_for "$name")

    echo "$PROG: building release binaries and SQL SDK shared library..."
    cargo build --release --workspace --locked
    if command -v nix >/dev/null 2>&1; then
        nix develop --no-update-lock-file -c make -f engine/sdk/Makefile sdk-shared-release
    else
        make -f engine/sdk/Makefile sdk-shared-release
    fi

    local bin_dir="$REPO_ROOT/target/release"
    local sdk_release_src="$REPO_ROOT/target/sdk-v1/releases/linux-x86_64/x86_64-v1/nixos-x86_64-glibc-2.42/sdk-1-abis1"
    echo "$PROG: redeploying binaries and SDK library for instance '$name' only (other instances are unaffected)..."
    systemctl --user stop "$gateway_unit" "$supervisor_unit" 2>/dev/null || true
    for bin in prdb-supervisor prdb-gateway prdb-executor prdb-optimizer prdb-init prdb-maintain prdb-landlock-run prdb-bench prdb-client; do
        install -m 0755 "$bin_dir/$bin" "$exec_root/$bin"
    done
    install -m 0755 "$REPO_ROOT/engine/tools/with_delegated_cgroup.sh" "$exec_root/with_delegated_cgroup.sh"
    if [[ -f "$sdk_release_src/libprdb_sql.so.1" ]]; then
        chmod -R u+w "$state_root/sdk-repo" 2>/dev/null || true
        rm -rf "$state_root/sdk-repo/release-1"
        "$exec_root/prdb-bench" --prepare-sdk-repo "$state_root/sdk-repo" "$sdk_release_src"
    fi

    echo "$PROG: restarting instance '$name'..."
    systemctl --user start "$supervisor_unit"
    systemctl --user start "$gateway_unit"
    echo "$PROG: instance '$name' updated and restarted"
}

cmd_delete() {
    local name= yes=0 keep=0
    while (($#)); do
        case "$1" in
            --keep-data) keep=1; shift;;
            --yes|-y) yes=1; shift;;
            --help|-h) usage; return 0;;
            -*) die "unknown option: $1";;
            *) if [[ -z "$name" ]]; then name=$1; shift; else die "unexpected argument: $1"; fi;;
        esac
    done
    require_name "$name" delete
    local -a extra=()
    ((!keep)) || extra+=(--keep-data)
    ((!yes)) || extra+=(--yes)
    "$REPO_ROOT/contrib/remove-user-instance.sh" --name "bench-$name" "${extra[@]}"
}

cmd_list() {
    local unit_dir found=0
    unit_dir=$(unit_root_dir)
    printf '%-20s %-8s %-9s %-9s %-12s %s\n' "NAME" "PORT" "STATE" "SIZE_GB" "PROVISIONED" "PROVISIONED_AT"
    for gw in "$unit_dir"/prdb-bench-*-gateway.service; do
        [[ -e "$gw" ]] || continue
        found=1
        local unit_name base name
        unit_name=$(basename "$gw")
        base=${unit_name#prdb-bench-}
        name=${base%-gateway.service}
        local state_root meta line port size_gb provisioned provisioned_at
        state_root=$(state_root_for "$name")
        meta="$state_root/bench-meta.env"
        line=$(
            if [[ -f "$meta" ]]; then
                # shellcheck disable=SC1090
                source "$meta"
                printf '%s\t%s\t%s\t%s' "${PORT:-?}" "${SIZE_GB:-?}" "${PROVISIONED:-?}" "${PROVISIONED_AT:-"-"}"
            else
                printf '?\t?\t?\t-'
            fi
        )
        IFS=$'\t' read -r port size_gb provisioned provisioned_at <<< "$line"
        local state="stopped"
        systemctl --user is-active --quiet "prdb-bench-$name-gateway.service" 2>/dev/null && state="running"
        printf '%-20s %-8s %-9s %-9s %-12s %s\n' "$name" "$port" "$state" "$size_gb" "$provisioned" "$provisioned_at"
    done
    ((found)) || echo "$PROG: no benchmark instances installed"
}

cmd_provision() {
    local name= size_gb= oltp_threads= insert_batch_size=1000 load_threads=
    local -a extra=()
    while (($#)); do
        case "$1" in
            --size-gb) size_gb=$2; shift 2;;
            --oltp-threads) oltp_threads=$2; shift 2;;
            --insert-batch-size) insert_batch_size=$2; shift 2;;
            --load-threads) load_threads=$2; shift 2;;
            --keep-data) extra+=(--keep-data); shift;;
            --help|-h) usage; return 0;;
            -*) die "unknown option: $1";;
            *) if [[ -z "$name" ]]; then name=$1; shift; else die "unexpected argument: $1"; fi;;
        esac
    done
    require_name "$name" provision
    require_installed "$name"

    load_meta "$name"
    size_gb=${size_gb:-${SIZE_GB:-5.0}}
    oltp_threads=${oltp_threads:-${OLTP_THREADS:-4}}
    # Leave --load-threads unset by default so prdb-bench's own default (CPU
    # core count) applies; only pass it through when the caller overrides it.
    [[ -z "$load_threads" ]] || extra+=(--load-threads "$load_threads")

    echo "$PROG: provisioning instance '$name' ($size_gb GB, $oltp_threads OLTP threads for sizing)..."
    "$EXEC_ROOT/prdb-bench" provision \
        --address "127.0.0.1:${PORT:?missing PORT in $META_PATH}" \
        --admin-credentials "${ADMIN_CREDENTIALS:?missing ADMIN_CREDENTIALS in $META_PATH}" \
        --prdb-client "$EXEC_ROOT/prdb-client" \
        --run-dir "${RUN_DIR:?missing RUN_DIR in $META_PATH}" \
        --size-gb "$size_gb" \
        --oltp-threads "$oltp_threads" \
        --insert-batch-size "$insert_batch_size" \
        "${extra[@]}"

    local now
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    sed -i \
        -e "s/^SIZE_GB=.*/SIZE_GB=$size_gb/" \
        -e "s/^OLTP_THREADS=.*/OLTP_THREADS=$oltp_threads/" \
        -e "s/^PROVISIONED=.*/PROVISIONED=1/" \
        -e "s/^PROVISIONED_AT=.*/PROVISIONED_AT=$now/" \
        "$META_PATH"
    echo "$PROG: instance '$name' provisioned"
}

cmd_run_test() {
    local name=
    local -a passthrough=()
    while (($#)); do
        case "$1" in
            --oltp-threads|--olap-threads|--duration-secs|--warmup-secs|--workload|--micro-insert-batch-rows)
                passthrough+=("$1" "$2"); shift 2;;
            --keep-data) passthrough+=(--keep-data); shift;;
            --help|-h) usage; return 0;;
            -*) die "unknown option: $1";;
            *) if [[ -z "$name" ]]; then name=$1; shift; else die "unexpected argument: $1"; fi;;
        esac
    done
    require_name "$name" run-test
    require_installed "$name"
    systemctl --user is-active --quiet "$(gateway_unit_for "$name")" \
        || die "instance '$name' is not running (use '$PROG start $name' first)"

    load_meta "$name"
    [[ "${PROVISIONED:-0}" == "1" ]] \
        || die "instance '$name' has not been provisioned yet (run '$PROG provision $name' first)"

    "$EXEC_ROOT/prdb-bench" run-test \
        --address "127.0.0.1:${PORT:?missing PORT in $META_PATH}" \
        --admin-credentials "${ADMIN_CREDENTIALS:?missing ADMIN_CREDENTIALS in $META_PATH}" \
        --run-dir "${RUN_DIR:?missing RUN_DIR in $META_PATH}" \
        "${passthrough[@]}"
}

subcommand="${1:-}"
case "$subcommand" in
    start) shift; cmd_start "$@";;
    stop) shift; cmd_stop "$@";;
    update) shift; cmd_update "$@";;
    delete) shift; cmd_delete "$@";;
    list) shift; cmd_list "$@";;
    provision) shift; cmd_provision "$@";;
    run-test) shift; cmd_run_test "$@";;
    --help|-h|"") usage;;
    *) die "unknown subcommand: $subcommand";;
esac
