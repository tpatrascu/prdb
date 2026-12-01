#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Install and start a named PRDB benchmark instance for the current systemd
user. Sibling to install-user-instance.sh, using the same state/config/unit
path conventions (so remove-user-instance.sh removes a benchmark instance
unmodified), sized for benchmark workloads instead of light personal use.

Usage:
  install-benchmark-instance.sh --name NAME --port PORT --administrator NAME \
    --runtime-profile NAME --cpu-baseline NAME --runtime-read-execute PATH \
    [--runtime-read-execute PATH ...] [--allowed-dependency NAME ...] \
    [--size-gb N] [--oltp-threads N] [--olap-threads N]

Options:
  --control-port PORT             Control listener port (default: PORT + 1)
  --state-dir PATH                Absolute path to a new instance directory
  --copy-timings                  Record phase timings in PATH/supervisor.log
  --size-gb N                     Target database size in GB, for resource
                                   sizing only (default 5.0)
  --oltp-threads N                Expected concurrent OLTP threads, for
                                   resource sizing only (default 4)
  --olap-threads N                Expected concurrent OLAP threads, for
                                   resource sizing only (default 2)
  --expires-in-seconds N          Bootstrap credential lifetime (default: 2592000)
  --runtime-read-execute PATH     Validated runtime file, repeatable
  --allowed-dependency NAME       Runtime dependency, repeatable
                                   (default: libc.so.6 libprdb_sql.so.1)
  --help

Build artifacts must exist in target/release (cargo build --release
--workspace --locked) and target/release-profile (make -f
engine/sdk/Makefile release-profile) -- the benchmark workload is plain
SQL-text submission, which requires an installed SQL SDK release.

Unlike install-user-instance.sh, every benchmark instance gets its own
private copy of the PRDB binaries under its own state directory (not the
shared ~/.local/libexec/prdb), so updating one benchmark instance's build
never disturbs any other instance, benchmark or otherwise. Runtime files and
profile values must match a profile validated for this host. The gateway
binds to loopback.
EOF
}

die() { printf 'install-benchmark-instance: %s\n' "$*" >&2; exit 2; }
valid_path() {
    [[ "$1" == /* && "$1" != *[[:space:]]* && "$1" != *\\* ]] || die "paths must be absolute, contain no whitespace, and contain no backslashes: $1"
}
normalize_port() {
    local value=$1
    [[ "$value" =~ ^[0-9]{1,5}$ ]] || die "port must be a number in 1..65535: $value"
    value=$((10#$value))
    ((value >= 1 && value <= 65535)) || die "port must be a number in 1..65535: $1"
    printf '%d' "$value"
}

name=
state_dir=
copy_timings=0
port=
control_port=
administrator=
runtime_profile=
cpu_baseline=
expires=2592000
size_gb=5.0
oltp_threads=4
olap_threads=2
declare -a runtime_files=()
declare -a dependencies=()
while (($#)); do
    case "$1" in
        --name|--state-dir|--port|--control-port|--administrator|--runtime-profile|--cpu-baseline|--expires-in-seconds|--runtime-read-execute|--allowed-dependency|--size-gb|--oltp-threads|--olap-threads)
            (($# >= 2)) || die "missing value for $1"
            flag=$1 value=$2; shift 2
            case "$flag" in
                --name) name=$value;;
                --state-dir) state_dir=$value;;
                --port) port=$value;;
                --control-port) control_port=$value;;
                --administrator) administrator=$value;;
                --runtime-profile) runtime_profile=$value;;
                --cpu-baseline) cpu_baseline=$value;;
                --expires-in-seconds) expires=$value;;
                --runtime-read-execute) runtime_files+=("$value");;
                --allowed-dependency) dependencies+=("$value");;
                --size-gb) size_gb=$value;;
                --oltp-threads) oltp_threads=$value;;
                --olap-threads) olap_threads=$value;;
            esac
            ;;
        --copy-timings) copy_timings=1; shift;;
        --help|-h) usage; exit 0;;
        *) die "unknown option: $1";;
    esac
done

[[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$ ]] || die '--name must be 1-48 letters, digits, dot, underscore, or hyphen'
[[ -n "$port" ]] || die '--port is required'
port=$(normalize_port "$port")
((port <= 65534)) || die '--port must be in 1..65534 so a default control port is available'
if [[ -z "$control_port" ]]; then control_port=$((port + 1)); else control_port=$(normalize_port "$control_port"); fi
((port != control_port)) || die 'gateway and control ports must differ'
[[ -n "$administrator" && "$administrator" != *[[:space:]]* && -n "$runtime_profile" && "$runtime_profile" != *[[:space:]]* && -n "$cpu_baseline" && "$cpu_baseline" != *[[:space:]]* ]] || die 'administrator and profile names must be non-empty and contain no whitespace'
[[ "$expires" =~ ^[0-9]+$ ]] && ((10#$expires > 0)) || die '--expires-in-seconds must be positive'
[[ "$size_gb" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die '--size-gb must be a positive number'
awk -v v="$size_gb" 'BEGIN { exit !(v > 0) }' || die '--size-gb must be a positive number'
[[ "$oltp_threads" =~ ^[0-9]+$ ]] && ((10#$oltp_threads > 0)) || die '--oltp-threads must be a positive integer'
[[ "$olap_threads" =~ ^[0-9]+$ ]] || die '--olap-threads must be a non-negative integer'
((${#runtime_files[@]})) || die 'supply at least one --runtime-read-execute path'
for path in "${runtime_files[@]}"; do valid_path "$path"; done
for dep in "${dependencies[@]}"; do [[ "$dep" != *[[:space:]]* && "$dep" != *\\* ]] || die 'dependency names may not contain whitespace or backslashes'; done
if ((${#dependencies[@]} == 0)); then dependencies=(libc.so.6 libprdb_sql.so.1); fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
bin_dir="$repo_root/target/release"
profile_dir="$repo_root/target/release-profile"
sdk_release_src="$profile_dir/sdk/releases/linux-x86_64/x86_64-v1/nixos-x86_64-glibc-2.42/sdk-1-abis1"
declare -a instance_binaries=(prdb-supervisor prdb-gateway prdb-executor prdb-optimizer prdb-init prdb-maintain prdb-landlock-run prdb-bench prdb-client)
for bin in "${instance_binaries[@]}"; do
    [[ -x "$bin_dir/$bin" ]] || die "missing executable $bin_dir/$bin (build the release binaries first: cargo build --release --workspace --locked)"
done
[[ -x "$repo_root/engine/tools/with_delegated_cgroup.sh" ]] || die 'missing delegated cgroup launcher'
[[ -f "$sdk_release_src/libprdb_sql.so.1" && -f "$sdk_release_src/sdk-release.json" ]] || die "missing SQL SDK release at $sdk_release_src (build it first: make -f engine/sdk/Makefile release-profile)"

uid=$(id -u)
home=$(getent passwd "$USER" | cut -d: -f6)
[[ -n "$home" && "$home" == /* && "$home" != *[[:space:]]* ]] || die 'could not resolve an absolute, whitespace-free home directory'
state_root="$home/.local/state/prdb/instances/$name"
if [[ -n "$state_dir" ]]; then
    [[ "$state_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die '--state-dir must be a simple absolute path'
    [[ "$state_dir" == "$(realpath -m -- "$state_dir")" ]] || die '--state-dir must be canonical'
    state_root=$state_dir
fi
config_root="$home/.config/prdb/instances"
exec_root="$state_root/bin"
unit_root="$home/.config/systemd/user"
runtime_root="/run/user/$uid/prdb/$name"
instance_dir="$state_root/instance"
lock_path="$instance_dir/.prdb.lock"
(( ${#lock_path} < 108 )) || die 'state directory path is too long for the instance Unix lock socket; choose a shorter --state-dir'
scratch_dir="$state_root/scratch"
spill_dir="$state_root/spill"
sdk_repo_dir="$state_root/sdk-repo"
run_dir="$state_root/bench-run"
socket="$runtime_root/supervisor.sock"
supervisor_unit="prdb-$name-supervisor.service"
gateway_unit="prdb-$name-gateway.service"
supervisor_env="$config_root/$name-supervisor.env"
gateway_env="$config_root/$name-gateway.env"
meta_file="$state_root/bench-meta.env"

for path in "$state_root" "$supervisor_env" "$gateway_env" "$unit_root/$supervisor_unit" "$unit_root/$gateway_unit"; do
    [[ ! -e "$path" && ! -L "$path" ]] || die "instance already exists or has conflicting files: $path"
done

# NOTE: $instance_dir is deliberately not created here -- prdb-init creates
# it itself (bootstrap::initialize fails with AlreadyExists if its target
# directory already exists, even empty) and sets its own 0700 permissions.
mkdir -p "$exec_root" "$unit_root" "$config_root" "$state_root" "$scratch_dir" "$spill_dir" "$sdk_repo_dir" "$run_dir"
chmod 700 "$state_root" "$scratch_dir" "$spill_dir" "$sdk_repo_dir" "$run_dir"
for bin in "${instance_binaries[@]}"; do
    install -m 0755 "$bin_dir/$bin" "$exec_root/$bin"
done
install -m 0755 "$repo_root/engine/tools/with_delegated_cgroup.sh" "$exec_root/with_delegated_cgroup.sh"

echo "Preparing SQL SDK repository for $name..."
"$exec_root/prdb-bench" --prepare-sdk-repo "$sdk_repo_dir" "$sdk_release_src"

# Collect every directory needed to traverse from the filesystem root to the
# gateway executable and runtime libraries. The supervisor itself is NOT
# Landlock-confined (see the ExecStart note below), so this traverse set only
# needs to serve the gateway's own Landlock policy now.
declare -A traverse_seen=()
add_ancestors() {
    local current=$1
    # Landlock traversal rules only accept existing directories: a binary or
    # shared-library leaf (a file) or a not-yet-created directory
    # (prdb-init creates $instance_dir itself, after this point) contributes
    # only its ancestor directories, not itself.
    if [[ -d "$current" ]]; then
        traverse_seen["$current"]=1
    fi
    current=$(dirname -- "$current")
    while [[ "$current" != / ]]; do
        traverse_seen["$current"]=1
        current=$(dirname -- "$current")
    done
    traverse_seen[/]=1
}
for path in "$exec_root/prdb-gateway" "$runtime_root" "${runtime_files[@]}"; do
    add_ancestors "$path"
done
traverse_paths=()
for path in "${!traverse_seen[@]}"; do traverse_paths+=("$path"); done
IFS=' ' read -r -a traverse_paths <<< "$(printf '%s\n' "${traverse_paths[@]}" | awk '{print length, $0}' | sort -n | cut -d' ' -f2- | tr '\n' ' ')"

# Illustrative starting formulas, ported from engine/tools/run_benchmark.sh's
# sizing pass -- tune against real runs, not exact science. A benchmark
# instance needs resource ceilings scaled to --size-gb/thread counts, unlike
# install-user-instance.sh's small fixed personal-use defaults.
concurrency=$((oltp_threads + olap_threads))
prewarm_pool_size=$((concurrency + 2))
if ((prewarm_pool_size > 64)); then prewarm_pool_size=64; fi
cpu_quota_us=$((concurrency * 150000))
if ((cpu_quota_us < 800000)); then cpu_quota_us=800000; fi
max_active=$((concurrency * 8))
if ((max_active < 128)); then max_active=128; fi
memory_max_bytes=$(awk -v size_gb="$size_gb" -v concurrency="$concurrency" 'BEGIN {
    base = 8589934592;
    scaled = size_gb * 2 * 1073741824 + concurrency * 268435456;
    printf "%d\n", (scaled > base) ? scaled : base;
}')
# Both procs poll for new connections with a hand-rolled sleep loop instead
# of blocking accept(); a low interval keeps that poll from adding a
# per-query latency tax.
accept_poll_interval_ms=1

supervisor_args=(--instance-dir "$instance_dir" --service-socket "$socket" --gateway-uid "$uid" --cgroup-parent systemd --executor "$exec_root/prdb-executor" --optimizer "$exec_root/prdb-optimizer" --scratch-parent "$scratch_dir" --spill-parent "$spill_dir" --spill-max-bytes 34359738368 --spill-max-io-bytes 137438953472 --spill-max-streams 128 --spill-max-operations 1048576 --spill-max-response-bytes 1048576 --spill-max-service-bytes 68719476736 --runtime-profile "$runtime_profile" --cpu-baseline "$cpu_baseline" --sdk-repository-dir "$sdk_repo_dir" --sdk-repository-max-bytes 1073741824 --default-sdk-release 1 --retention-seconds 3600 --max-rows 1000000 --max-bytes 268435456 --max-total-result-bytes 2147483648 --max-invocation-scan-work 5000000000 --max-statistics-collection-rows 50000000 --max-principal-reservations 256 --max-pending-submissions 256 --max-active-invocations "$max_active" --max-active-per-principal "$max_active" --max-storage-active-snapshots "$max_active" --cpu-quota-us "$cpu_quota_us" --cpu-period-us 100000 --memory-max-bytes "$memory_max_bytes" --max-processes 256 --prewarm-pool-size "$prewarm_pool_size" --accept-poll-interval-ms "$accept_poll_interval_ms")
for path in "${runtime_files[@]}"; do supervisor_args+=(--runtime-read-execute "$path"); done
for dep in "${dependencies[@]}"; do supervisor_args+=(--allowed-dependency "$dep"); done
env_escape_words() { local out= item; for item in "$@"; do [[ -z "$out" ]] || out+='\ '; out+=$item; done; printf '%s' "$out"; }

# Cargo's release binaries can carry a RUNPATH into a checkout-local linker
# output directory. Worker processes clear their environment, so set each
# installed binary's RUNPATH to the exact runtime directories used by its
# Landlock allowlist instead of relying on the host ld.so cache.
declare -A runtime_dir_seen=()
for path in "${runtime_files[@]}"; do runtime_dir_seen["$(dirname -- "$path")"]=1; done
runtime_library_path=$(IFS=:; printf '%s' "${!runtime_dir_seen[*]}")
command -v patchelf >/dev/null || die 'patchelf is required to set the installed runtime library path'
for bin in "${instance_binaries[@]}"; do
    patchelf --set-rpath "$runtime_library_path" "$exec_root/$bin"
done

{
    printf 'PRDB_SUPERVISOR_ARGS=%s\n' "$(env_escape_words "${supervisor_args[@]}")"
    printf 'PRDB_AUDIT_JSONL_PATH=%s\n' "$state_root/audit.jsonl"
    printf 'PRDB_BENCH_COPY_TIMINGS=%s\n' "$copy_timings"
} > "$supervisor_env"
{
    printf 'PRDB_GATEWAY_ARGS=%s\n' "$(env_escape_words --bind 127.0.0.1:""$port"" --control-bind 127.0.0.1:""$control_port"" --service-socket "$socket" --service-uid "$uid" --connections-per-ip 10000 --auth-failures-per-ip 256 --workers 64 --queue-capacity 256 --idle-timeout-ms 600000 --accept-poll-interval-ms 1 --max-total-result-bytes 2147483648)"
    printf 'PRDB_GATEWAY_LANDLOCK_TRAVERSE_PATHS=%s\n' "$(env_escape_words "${traverse_paths[@]}")"
    printf 'PRDB_GATEWAY_LANDLOCK_PATHS=%s\n' "$(env_escape_words "$exec_root/prdb-gateway" "${runtime_files[@]}")"
} > "$gateway_env"
chmod 600 "$supervisor_env" "$gateway_env"

# The supervisor's ExecStart deliberately does NOT wrap it in
# prdb-landlock-run (unlike install-user-instance.sh's template). Each
# worker the supervisor spawns sets up its own user/mount/PID namespaces via
# a pre_exec hook that writes /proc/self/{setgroups,uid_map,gid_map} BEFORE
# that worker's own Landlock ruleset is applied (engine/src/linux_sandbox.rs,
# enter_worker_namespaces). Until that per-worker ruleset takes effect, the
# worker is still bound by whatever Landlock policy its parent (the
# supervisor) already has applied -- and /proc/self resolves per-process, so
# no rule added to the supervisor's own policy ahead of time could ever
# cover a not-yet-spawned worker's distinct /proc/<pid>/* paths. Landlock-
# confining the supervisor process itself is therefore incompatible with its
# own worker sandboxing and breaks every real query (DDL still works, since
# it never spawns a worker). cgroup delegation (which the supervisor does
# need) comes from with_delegated_cgroup.sh alone; the systemd-level
# UMask/NoNewPrivileges/ProtectSystem/ProtectHome/ReadWritePaths hardening
# below still applies regardless.
supervisor_stderr=
if ((copy_timings)); then
    supervisor_stderr="StandardError=append:$state_root/supervisor.log"
fi
cat > "$unit_root/$supervisor_unit" <<EOF
[Unit]
Description=PRDB benchmark supervisor instance $name
After=default.target

[Service]
Type=simple
Delegate=cpu memory pids
RuntimeDirectory=prdb/$name
RuntimeDirectoryMode=0700
EnvironmentFile=$supervisor_env
$supervisor_stderr
ExecStart=$exec_root/with_delegated_cgroup.sh $exec_root/prdb-supervisor \$PRDB_SUPERVISOR_ARGS
Restart=on-failure
RestartSec=2s
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$state_root $runtime_root

[Install]
WantedBy=default.target
EOF
cat > "$unit_root/$gateway_unit" <<EOF
[Unit]
Description=PRDB benchmark gateway instance $name
Requires=$supervisor_unit
After=$supervisor_unit

[Service]
Type=simple
EnvironmentFile=$gateway_env
ExecStart=$exec_root/prdb-landlock-run --traverse-env PRDB_GATEWAY_LANDLOCK_TRAVERSE_PATHS --read-execute $exec_root/prdb-gateway --read-execute-env PRDB_GATEWAY_LANDLOCK_PATHS --read $runtime_root -- $exec_root/prdb-gateway \$PRDB_GATEWAY_ARGS
Restart=on-failure
RestartSec=2s
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only

[Install]
WantedBy=default.target
EOF

credential="$state_root/admin.credentials"
"$exec_root/prdb-init" --instance-dir "$instance_dir" --administrator "$administrator" --credential-file "$credential" --expires-in-seconds "$expires"

{
    printf 'PORT=%s\n' "$port"
    printf 'CONTROL_PORT=%s\n' "$control_port"
    printf 'SIZE_GB=%s\n' "$size_gb"
    printf 'OLTP_THREADS=%s\n' "$oltp_threads"
    printf 'OLAP_THREADS=%s\n' "$olap_threads"
    printf 'ADMINISTRATOR=%s\n' "$administrator"
    printf 'INSTALLED_AT=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'PROVISIONED=0\n'
    printf 'PROVISIONED_AT=\n'
    printf 'RUN_DIR=%s\n' "$run_dir"
    printf 'ADMIN_CREDENTIALS=%s\n' "$credential"
} > "$meta_file"
chmod 600 "$meta_file"

systemctl --user daemon-reload
systemctl --user enable --now "$gateway_unit"
printf 'Installed benchmark instance %s on 127.0.0.1:%s (control: 127.0.0.1:%s).\n' "$name" "$port" "$control_port"
printf 'Bootstrap credentials: %s (mode 0600).\n' "$credential"
printf 'Instance metadata: %s\n' "$meta_file"
printf 'Services: %s %s\n' "$supervisor_unit" "$gateway_unit"
