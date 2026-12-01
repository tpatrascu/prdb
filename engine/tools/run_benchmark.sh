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
  run_benchmark.sh update NAME [--state-dir PATH]
  run_benchmark.sh delete NAME [--keep-data] [--yes]
  run_benchmark.sh list
  run_benchmark.sh provision NAME [--size-gb N] [--oltp-threads N]
                                  [--insert-batch-size N] [--load-threads N]
                                  [--skip-compact]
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
           after `delete`); never deletes previously loaded data. Large
           single-commit COPY chunks (e.g. a large --insert-batch-size) leave
           a backlog of not-yet-reclaimed redb pages behind; afterwards this
           stops the instance, runs `prdb-maintain compact` to reclaim it,
           then restarts and waits for readiness. Pass --skip-compact to
           leave that backlog in place (e.g. when immediately reprovisioning
           a throwaway instance and the extra downtime isn't worth it).
run-test   Run the OLTP/OLAP/micro-insert measurement workload against an
           already-provisioned instance. Safe to run repeatedly -- each
           call writes its own timestamped results. OLTP updates warehouse
           rows and micro-insert adds h_orders rows.

All instance state (database, binaries, credentials, systemd units) lives
under $HOME (~/.local/state/prdb/instances/bench-NAME, ~/.config/...), never
inside this repo checkout.
EOF
}

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 2; }

state_root_for() {
    if [[ -n "${BENCH_STATE_DIR_OVERRIDE:-}" ]]; then
        printf '%s' "$BENCH_STATE_DIR_OVERRIDE"
    else
        printf '%s/.local/state/prdb/instances/bench-%s' "$HOME" "$1"
    fi
}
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

# Polls until NAME's gateway can authenticate a connection against its
# backend (not just `systemctl --user is-active`, which goes true the
# instant the process is exec'd -- long before the supervisor behind it has
# actually created its service socket). Dies if it isn't ready within
# TIMEOUT_SECS.
#
# The default covers a cold-start validation pass over a sizeable, already-
# loaded database, not just process startup -- a multi-GB instance (e.g. one
# that accumulated extra rows across several interrupted `provision` runs)
# can legitimately take over a minute to come back up after `start`/
# `update`/`provision` restarts it, well past a tight few-second timeout.
wait_for_instance_ready() {
    local name=$1 timeout_secs=${2:-120}
    load_meta "$name"
    "$EXEC_ROOT/prdb-bench" wait-ready \
        --address "127.0.0.1:${PORT:?missing PORT in $META_PATH}" \
        --admin-credentials "${ADMIN_CREDENTIALS:?missing ADMIN_CREDENTIALS in $META_PATH}" \
        --timeout-secs "$timeout_secs" \
        || die "instance '$name' did not become ready within ${timeout_secs}s after restart"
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
        wait_for_instance_ready "$name"
        echo "$PROG: instance '$name' started"
        return 0
    fi

    echo "$PROG: building the release profile..."
    nix develop --no-update-lock-file -c make -f engine/sdk/Makefile release-profile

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
    local name= state_dir=
    while (($#)); do
        case "$1" in
            --state-dir) (($# >= 2)) || die 'missing value for --state-dir'; state_dir=$2; shift 2;;
            --help|-h) usage; return 0;;
            -*) die "unknown option: $1";;
            *) if [[ -z "$name" ]]; then name=$1; shift; else die "unexpected argument: $1"; fi;;
        esac
    done
    require_name "$name" update
    require_installed "$name"
    if [[ -n "$state_dir" ]]; then
        [[ "$state_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die '--state-dir must be a simple absolute path'
        [[ "$state_dir" == "$(realpath -m -- "$state_dir")" ]] || die '--state-dir must be canonical'
        BENCH_STATE_DIR_OVERRIDE=$state_dir
    fi

    local state_root exec_root
    state_root=$(state_root_for "$name")
    exec_root="$state_root/bin"
    local supervisor_unit gateway_unit
    supervisor_unit=$(supervisor_unit_for "$name")
    gateway_unit=$(gateway_unit_for "$name")

    echo "$PROG: building release binaries and SQL SDK shared library..."
    nix develop --no-update-lock-file -c cargo build --release --workspace --locked
    nix develop --no-update-lock-file -c make -f engine/sdk/Makefile sdk-shared-release

    local bin_dir="$REPO_ROOT/target/release"
    local sdk_release_src="$REPO_ROOT/target/sdk-v1/releases/linux-x86_64/x86_64-v1/nixos-x86_64-glibc-2.42/sdk-1-abis1"
    # A rebuild may select different Nix store paths for the dynamic loader
    # and shared libraries. Refresh both the supervisor's worker allowlist
    # and the gateway's Landlock rules before either service restarts.
    local supervisor_env="$HOME/.config/prdb/instances/bench-$name-supervisor.env"
    local gateway_env="$HOME/.config/prdb/instances/bench-$name-gateway.env"
    [[ -f "$supervisor_env" && -f "$gateway_env" ]] || die "missing service environment for '$name'"
    # shellcheck disable=SC1090
    source "$supervisor_env"
    # shellcheck disable=SC1090
    source "$gateway_env"
    local -a old_supervisor_args refreshed_supervisor_args runtime_files gateway_files gateway_args
    read -r -a old_supervisor_args <<< "$PRDB_SUPERVISOR_ARGS"
    read -r -a gateway_args <<< "$PRDB_GATEWAY_ARGS"
    refreshed_supervisor_args=()
    for ((i=0; i<${#old_supervisor_args[@]}; i++)); do
        if [[ "${old_supervisor_args[i]}" == --runtime-read-execute ]]; then
            ((i+=1))
        else
            refreshed_supervisor_args+=("${old_supervisor_args[i]}")
        fi
    done
    mapfile -t runtime_files < <(ldd "$bin_dir/prdb-executor" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u)
    mapfile -t gateway_files < <(ldd "$bin_dir/prdb-gateway" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u)
    ((${#runtime_files[@]} && ${#gateway_files[@]})) || die 'could not resolve rebuilt runtime libraries'
    local -A runtime_dir_seen=()
    for path in "${runtime_files[@]}" "${gateway_files[@]}"; do runtime_dir_seen["$(dirname -- "$path")"]=1; done
    local runtime_library_path
    runtime_library_path=$(IFS=:; printf '%s' "${!runtime_dir_seen[*]}")
    for path in "${runtime_files[@]}"; do refreshed_supervisor_args+=(--runtime-read-execute "$path"); done
    local -A traverse_seen=()
    add_ancestors() {
        local current=$1
        [[ ! -d "$current" ]] || traverse_seen["$current"]=1
        current=$(dirname -- "$current")
        while [[ "$current" != / ]]; do
            traverse_seen["$current"]=1
            current=$(dirname -- "$current")
        done
        traverse_seen[/]=1
    }
    local runtime_root="/run/user/$(id -u)/prdb/bench-$name"
    for path in "$exec_root/prdb-gateway" "$runtime_root" "${gateway_files[@]}"; do add_ancestors "$path"; done
    local -a traverse_paths=()
    mapfile -t traverse_paths < <(printf '%s\n' "${!traverse_seen[@]}" | awk '{print length, $0}' | sort -n | cut -d' ' -f2-)
    env_escape_words() { local out= item; for item in "$@"; do [[ -z "$out" ]] || out+='\ '; out+=$item; done; printf '%s' "$out"; }
    systemctl --user stop "$gateway_unit" "$supervisor_unit"
    {
        printf 'PRDB_SUPERVISOR_ARGS=%s\n' "$(env_escape_words "${refreshed_supervisor_args[@]}")"
        printf 'PRDB_AUDIT_JSONL_PATH=%s\n' "$PRDB_AUDIT_JSONL_PATH"
        printf 'PRDB_BENCH_COPY_TIMINGS=%s\n' "$PRDB_BENCH_COPY_TIMINGS"
    } > "$supervisor_env"
    {
        printf 'PRDB_GATEWAY_ARGS=%s\n' "$(env_escape_words "${gateway_args[@]}")"
        printf 'PRDB_GATEWAY_LANDLOCK_TRAVERSE_PATHS=%s\n' "$(env_escape_words "${traverse_paths[@]}")"
        printf 'PRDB_GATEWAY_LANDLOCK_PATHS=%s\n' "$(env_escape_words "$exec_root/prdb-gateway" "${gateway_files[@]}")"
    } > "$gateway_env"
    echo "$PROG: redeploying binaries and SDK library for instance '$name' only (other instances are unaffected)..."
    for bin in prdb-supervisor prdb-gateway prdb-executor prdb-optimizer prdb-init prdb-maintain prdb-landlock-run prdb-bench prdb-client; do
        install -m 0755 "$bin_dir/$bin" "$exec_root/$bin"
        patchelf --set-rpath "$runtime_library_path" "$exec_root/$bin"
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
    wait_for_instance_ready "$name"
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
    local name= size_gb= oltp_threads= insert_batch_size=1000 load_threads= skip_compact=0
    local -a extra=()
    while (($#)); do
        case "$1" in
            --size-gb) size_gb=$2; shift 2;;
            --oltp-threads) oltp_threads=$2; shift 2;;
            --insert-batch-size) insert_batch_size=$2; shift 2;;
            --load-threads) load_threads=$2; shift 2;;
            --keep-data) extra+=(--keep-data); shift;;
            --skip-compact) skip_compact=1; shift;;
            --help|-h) usage; return 0;;
            -*) die "unknown option: $1";;
            *) if [[ -z "$name" ]]; then name=$1; shift; else die "unexpected argument: $1"; fi;;
        esac
    done
    require_name "$name" provision
    require_installed "$name"
    systemctl --user is-active --quiet "$(gateway_unit_for "$name")" \
        || die "instance '$name' is not running (use '$PROG start $name' first)"
    wait_for_instance_ready "$name"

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

    if ((skip_compact)); then
        echo "$PROG: --skip-compact set; leaving instance '$name' running with its post-load reclamation backlog in place"
    else
        # A large single-commit COPY chunk leaves a backlog of not-yet-
        # reclaimed redb pages behind -- see doc/benchmark.md's
        # Troubleshooting section. prdb-maintain compact needs exclusive
        # access to the database file, so the instance must be stopped
        # first; restart it afterwards regardless of whether compaction
        # itself succeeded, so provisioning never exits with the instance
        # left down.
        echo "$PROG: compacting instance '$name' to reclaim its post-load redb backlog..."
        local instance_dir
        instance_dir="$(state_root_for "$name")/instance"
        systemctl --user stop "$(gateway_unit_for "$name")" "$(supervisor_unit_for "$name")"
        if "$EXEC_ROOT/prdb-maintain" compact --instance-dir "$instance_dir"; then
            echo "$PROG: compaction finished for '$name'"
        else
            echo "$PROG: warning: compaction failed for '$name'; continuing with the backlog in place" >&2
        fi
        systemctl --user start "$(supervisor_unit_for "$name")"
        systemctl --user start "$(gateway_unit_for "$name")"
        wait_for_instance_ready "$name"
    fi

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
    wait_for_instance_ready "$name" 10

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
