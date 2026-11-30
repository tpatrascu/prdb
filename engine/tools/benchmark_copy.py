#!/usr/bin/env python3
"""Compare durable COPY throughput using fresh, confined benchmark instances."""

import argparse
import collections
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import time


REPO = Path(__file__).resolve().parents[2]
CONTROL = (1000, 8)
SCREEN = (CONTROL, (4000, 4), (4000, 8), (16000, 4), (16000, 8))
SDK = (
    REPO / "target/release-profile/sdk/releases/linux-x86_64/x86_64-v1"
    / "nixos-x86_64-glibc-2.42/sdk-1-abis1/libprdb_sql.so.1"
)


def records(path):
    if path.exists():
        with path.open() as stream:
            for line in stream:
                kind, _, fields = line.partition(" ")
                if kind.startswith("copy_"):
                    yield kind, dict(field.split("=", 1) for field in fields.split())


def percentiles(samples):
    ordered = sorted(samples)
    return {
        f"p{p}_us": ordered[math.ceil(len(ordered) * p / 100) - 1]
        for p in (50, 95, 99)
    } if ordered else {}


def summarize(client_log, server_log):
    batches = []
    attempts = []
    for kind, record in records(client_log):
        if kind == "copy_batch":
            batches.append(record)
        elif kind == "copy_attempt":
            attempts.append(record)
    phases = {
        "chunk": [int(row["end_us"]) - int(row["start_us"]) for row in batches
                  if row["success"] == "true"]
    }
    committed = {row["id"] for row in attempts if row["outcome"] == "committed"}
    phases["upload"] = [int(row["upload_us"]) for row in attempts if row["id"] in committed]
    for kind, row in records(server_log):
        if row["id"] not in committed:
            continue
        keys = {
            "copy_launch": ("launch",),
            "copy_stage": ("stage",),
            "copy_commit": ("commit", "writer_wait"),
        }[kind]
        for key in keys:
            value = row[f"{key}_us"]
            if value != "-":
                phases.setdefault(key, []).append(int(value))
    rows = sum(int(row["rows"]) for row in batches if row["success"] == "true")
    attempt_numbers = collections.defaultdict(set)
    for row in attempts:
        attempt_numbers[(row["worker"], row["chunk"])].add(row["attempt"])
    seconds = (max(int(row["end_us"]) for row in batches)
               - min(int(row["start_us"]) for row in batches)) / 1e6 if batches else 0
    return {
        "copy_rows": rows,
        "copy_bytes": sum(int(row["bytes"]) for row in batches if row["success"] == "true"),
        "copy_seconds": seconds,
        "rows_per_second": rows / seconds if seconds else 0,
        "batch_errors": sum(row["success"] != "true" for row in batches),
        "attempt_outcomes": dict(collections.Counter(row["outcome"] for row in attempts)),
        "conflict_retries": sum(len(numbers) - 1 for numbers in attempt_numbers.values()),
        "phases": {
            key: {"samples": len(values), "total_us": sum(values), **percentiles(values)}
            for key, values in phases.items()
        },
        "complete_timings": bool(committed) and all(
            len(phases.get(key, [])) == len(committed)
            for key in ("chunk", "upload", "launch", "stage", "commit", "writer_wait")
        ),
    }


def available_port():
    for port in range(15580, 15780, 2):
        with socket.socket() as query, socket.socket() as control:
            try:
                query.bind(("127.0.0.1", port))
                control.bind(("127.0.0.1", port + 1))
                return port
            except OSError:
                continue
    raise RuntimeError("no free benchmark port pair")


def systemctl(*args, **kwargs):
    return subprocess.run(["systemctl", "--user", *args], text=True, **kwargs)


def service_metrics(unit):
    output = systemctl(
        "show", unit, "-p", "ControlGroup", "-p", "NRestarts",
        "-p", "InvocationID", check=True, capture_output=True,
    ).stdout
    return dict(line.split("=", 1) for line in output.splitlines())


def wait_for_gateway(name, port):
    socket_path = Path(f"/run/user/{os.getuid()}/prdb/{name}/supervisor.sock")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if socket_path.is_socket():
            try:
                for listener in (port, port + 1):
                    with socket.create_connection(("127.0.0.1", listener), timeout=0.1):
                        pass
                return
            except OSError:
                pass
        time.sleep(0.05)
    raise RuntimeError("supervisor socket and both gateway listeners did not become ready")


def digests(paths):
    hashes = {}
    for path in paths:
        with path.open("rb") as binary:
            hashes[path.name] = hashlib.file_digest(binary, "sha256").hexdigest()
    return hashes


def remove_trial_state(state):
    # The SDK repository seals installed release directories with mode 0500.
    # The service is stopped and this tree belongs only to the current trial.
    for directory, _, _ in os.walk(state, followlinks=False):
        path = Path(directory)
        path.chmod(stat.S_IMODE(path.stat().st_mode) | stat.S_IWUSR)
    shutil.rmtree(state)


def trial(root, output, size, batch, loaders, runtime, artifacts, hashes):
    label = f"{size:g}g-{batch}x{loaders}"
    evidence = output / label
    evidence.mkdir()
    name = f"bench-copy-{output.name}-{label}"
    state = root / "runs" / name
    state.parent.mkdir(exist_ok=True)
    if state.exists() or state.is_symlink():
        raise RuntimeError(f"trial directory already exists: {state}")
    if digests(artifacts) != hashes:
        raise RuntimeError("release artifacts changed between trials")
    supervisor = f"prdb-{name}-supervisor.service"
    gateway = f"prdb-{name}-gateway.service"
    port = available_port()
    client_log = evidence / "provision.log"
    server_log = evidence / "supervisor.log"
    env = dict(os.environ, PRDB_BENCH_COPY_TIMINGS="1",
               PRDB_TEST_RUN_DIR=str(state))
    started = time.monotonic()
    result = {"size_gb": size, "batch_rows": batch, "loaders": loaders}
    with client_log.open("w") as log:
        try:
            subprocess.run([
                "bash", "contrib/install-benchmark-instance.sh", "--name", name,
                "--state-dir", str(state), "--copy-timings", "--port", str(port),
                "--administrator", "admin", "--size-gb", str(size), "--oltp-threads", "20",
                "--olap-threads", "2", "--cpu-baseline", "x86_64-v1",
                "--runtime-profile", "nixos-x86_64-glibc-2.42", *runtime,
            ], cwd=REPO, env=env, stdout=log, stderr=log, check=True)
            before = service_metrics(supervisor)
            if not before["ControlGroup"]:
                raise RuntimeError("supervisor did not acquire a systemd cgroup")
            cgroup = Path("/sys/fs/cgroup") / before["ControlGroup"].lstrip("/")
            port_arg = f"127.0.0.1:{port}"
            bench = state / "bin/prdb-bench"
            run_dir = state / "bench-run"
            wait_for_gateway(name, port)
            run = subprocess.run([
                bench, "provision", "--address", port_arg,
                "--admin-credentials", state / "admin.credentials",
                "--prdb-client", state / "bin/prdb-client", "--run-dir", run_dir,
                "--size-gb", str(size), "--oltp-threads", "20",
                "--insert-batch-size", str(batch), "--load-threads", str(loaders),
            ], env=env, stdout=log, stderr=log)
            after = service_metrics(supervisor)
            result["provision_exit"] = run.returncode
            result["service_restarted"] = (
                before["InvocationID"] != after["InvocationID"] or
                before["NRestarts"] != after["NRestarts"]
            )
            result["peak_service_memory_bytes"] = int((cgroup / "memory.peak").read_text())
            result["memory_events"] = {
                key: int(value) for key, value in
                (line.split() for line in (cgroup / "memory.events").read_text().splitlines())
            }
            systemctl("stop", gateway, supervisor, check=True, stdout=log, stderr=log)
            result["allocated_db_bytes"] = (state / "instance/storage.redb").stat().st_blocks * 512
            if run.returncode == 0:
                with (evidence / "row-counts.log").open("w") as counts:
                    verify = subprocess.run([
                        bench, "verify-load", state / "instance", run_dir,
                    ], stdout=counts, stderr=counts)
                result["verified_rows"] = verify.returncode == 0
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
            result["infrastructure_error"] = str(exc)
        finally:
            cleanup = subprocess.run([
                "bash", "contrib/remove-user-instance.sh", "--name", name,
                "--state-dir", str(state), "--keep-data", "--yes",
            ], cwd=REPO, stdout=log, stderr=log)
            if cleanup.returncode:
                result["cleanup_failed"] = True
            if (state / "supervisor.log").is_file():
                shutil.copyfile(state / "supervisor.log", server_log)
            if (state / "bench-run/logs/queries.log").is_file():
                shutil.copyfile(state / "bench-run/logs/queries.log", evidence / "queries.log")
            if state.exists() and not cleanup.returncode:
                try:
                    remove_trial_state(state)
                except OSError as exc:
                    result["cleanup_failed"] = str(exc)
    result.update(summarize(client_log, server_log))
    result["wall_seconds"] = time.monotonic() - started
    result["eligible"] = (
        result.get("provision_exit") == 0 and result.get("verified_rows") is True
        and not result["batch_errors"] and not result.get("service_restarted")
        and not result.get("infrastructure_error") and not result.get("cleanup_failed")
        and not any(result["memory_events"].get(key, 0)
                    for key in ("oom", "oom_kill", "oom_group_kill"))
        and result["complete_timings"]
    )
    (evidence / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{label}: {result['rows_per_second']:.0f} rows/s, eligible={result['eligible']}", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screen-only", action="store_true")
    parser.add_argument("--resume", type=Path, metavar="RESULTS_DIR",
                        help="reuse finished COPY measurements from an earlier run")
    args = parser.parse_args()
    root = Path.home() / "tmp/prdb-tests"
    short_tmp = Path.home() / "t"
    (root / "t").mkdir(parents=True, exist_ok=True)
    if not short_tmp.exists() and not short_tmp.is_symlink():
        short_tmp.symlink_to(root / "t")
    if short_tmp.resolve() != (root / "t").resolve():
        parser.error(f"{short_tmp} must point to {root / 't'}")
    os.environ["TMPDIR"] = str(short_tmp)
    os.environ["PRDB_TEST_ROOT"] = str(root)
    if args.resume:
        output = args.resume.resolve()
        if output.parent != (root / "copy-results").resolve() or not output.name.isdigit():
            parser.error("--resume must point to a run under ~/tmp/prdb-tests/copy-results")
    else:
        output = root / "copy-results" / str(time.time_ns() // 10**9)
        output.mkdir(parents=True, mode=0o700)
    print(f"Results directory: {output}", flush=True)
    executables = sorted(path for path in (REPO / "target/release").glob("prdb-*")
                         if path.is_file() and path.suffix != ".d")
    artifacts = [*executables, SDK]
    hashes = digests(artifacts)
    manifest = output / "artifacts.json"
    if args.resume:
        if json.loads(manifest.read_text()) != hashes:
            parser.error("release artifacts differ from the original run")
    else:
        manifest.write_text(json.dumps(hashes, indent=2) + "\n")
    ldd = subprocess.check_output(["ldd", REPO / "target/release/prdb-executor"], text=True)
    runtime = [part for path in sorted(set(re.findall(r"(?m)(?:^|\s)(/\S+)", ldd)))
               for part in ("--runtime-read-execute", path)]
    def run(size, config):
        label = f"{size:g}g-{config[0]}x{config[1]}"
        evidence = output / label
        if evidence.exists():
            summary = evidence / "summary.json"
            if summary.is_file():
                result = json.loads(summary.read_text())
                if result["copy_rows"] or result["batch_errors"]:
                    print(f"{label}: reusing recorded COPY trial", flush=True)
                    return result
            evidence.rename(output / f"{label}-incomplete-{time.time_ns()}")
        return trial(root, output, size, *config, runtime, artifacts, hashes)

    screen = [run(0.1, config) for config in SCREEN]
    eligible = [row for row in screen if row["eligible"]]
    winner = max(eligible, key=lambda row: row["rows_per_second"], default=None)
    full = []
    recommended = None
    if winner and not args.screen_only:
        configuration = (winner["batch_rows"], winner["loaders"])
        control = run(1.0, CONTROL)
        full.append(control)
        if configuration != CONTROL and control["eligible"]:
            candidate = run(1.0, configuration)
            full.append(candidate)
            if (candidate["eligible"]
                and candidate["rows_per_second"] >= 1.2 * control["rows_per_second"]
                and candidate["peak_service_memory_bytes"] <= control["peak_service_memory_bytes"]):
                recommended = {"batch_rows": configuration[0], "loaders": configuration[1]}
    report = {"screen": screen, "full": full, "recommended": recommended}
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return 0 if eligible and (args.screen_only or full[0]["eligible"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
