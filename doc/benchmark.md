# Benchmark Tooling

`engine/tools/run_benchmark.sh` manages named PRDB benchmark instances: provision schema and TPC-C/TPC-H-style data once, then measure against the same loaded instance as many times as you like, without reloading data for every run.

## Overview & Architecture

Each benchmark instance is a persistent systemd user service pair (`prdb-supervisor` + `prdb-gateway`), installed by `contrib/install-benchmark-instance.sh` — a sibling to `contrib/install-user-instance.sh`, following the same `~/.local/state/prdb/instances/`, `~/.config/systemd/user/` conventions, so `contrib/remove-user-instance.sh` removes a benchmark instance unmodified.

All instance state — database, binaries, credentials, systemd units — lives under `$HOME`, never inside this repo checkout. The repo (`target/release/*`) is only ever a *source* that `start`/`update` copy binaries **from**.

Unlike `install-user-instance.sh`, every benchmark instance gets its **own private copy** of the PRDB binaries (`~/.local/state/prdb/instances/bench-<name>/bin/`), not a shared path. `run_benchmark.sh update <name>` can therefore refresh one instance's build without disturbing any other instance, benchmark or personal.

## Instance Lifecycle: `start` / `stop` / `update` / `delete` / `list`

```sh
engine/tools/run_benchmark.sh start demo --size-gb 5 --port 15432
engine/tools/run_benchmark.sh list
engine/tools/run_benchmark.sh stop demo
engine/tools/run_benchmark.sh start demo      # resumes; no reprovisioning
engine/tools/run_benchmark.sh update demo     # rebuild + redeploy binaries to this instance only, restart
engine/tools/run_benchmark.sh delete demo --yes
```

- **`start`**: installs (first time) or starts (subsequent times) the named instance. `--size-gb`/`--oltp-threads`/`--olap-threads` here only size the **supervisor's process-level resource limits** (memory, CPU quota, scan-work budget) — pass the same values again to `provision` to size the actual dataset.
- **`stop`**: stops the instance's processes without deleting anything.
- **`update`**: rebuilds release binaries in the locked Nix shell, refreshes the service runtime-library and Landlock paths, and redeploys binaries to *this instance's own* `bin/` directory before restarting. Use this to pick up code changes without reprovisioning or reloading data. Pass `--state-dir PATH` when the instance was installed with a custom external state directory.
- **`delete`**: stops and permanently removes the instance via `contrib/remove-user-instance.sh` (supports `--keep-data`/`--yes` — see that script's `--help`). For a custom external state directory, call `remove-user-instance.sh --name bench-NAME --state-dir PATH` directly.
- **`list`**: shows every installed benchmark instance — name, port, running state, provisioned size/timestamp (read from each instance's `bench-meta.env`).

## Provisioning: `run_benchmark.sh provision`

```sh
engine/tools/run_benchmark.sh provision demo --size-gb 5 --load-threads 8 --insert-batch-size 1000
```

Creates the `bench` schema, workload profiles, 13 TPC-C/TPC-H-style tables and indexes, the `bench_oltp_user`/`bench_olap_user`/`bench_micro_insert_user` principals, grants, and row/cell policies, then loads the dataset. Internally this calls `prdb-bench provision`, writing credentials/scope files and `provision.meta` into a persistent run directory (`~/.local/state/prdb/instances/bench-<name>/bench-run/`) that is never deleted — `provision` only needs to run once per instance (or again after `delete`).

`--insert-batch-size` targets rows per COPY chunk and is clamped to the bulk-load profile's current 65,536-row per-commit ceiling. A 64,000-row chunk is supported when the dataset contains that many rows in a COPY-loaded table. The benchmark scales its requested load deadline with the batch size, up to the supervisor's current 900,000 ms admission ceiling. Larger batches are capacity experiments, not production sizing evidence — see the Troubleshooting section below on the memory tradeoff of large batches.

If `--size-gb`/`--oltp-threads` are omitted, they default from the instance's `bench-meta.env` (what `start` was given).

Once the load finishes, `provision` stops the instance, runs `prdb-maintain compact` to reclaim the redb page backlog a large-batch COPY load leaves behind (see Troubleshooting), then restarts and waits for readiness before returning. This adds some downtime proportional to dataset size (well under a second for a 0.05 GB instance; scale accordingly for larger ones). Pass `--skip-compact` to leave the backlog in place instead, e.g. when immediately reprovisioning a throwaway instance where the extra downtime isn't worth it.

## Running a Benchmark: `run_benchmark.sh run-test`

See [measuring benchmark latency](benchmark-latency.md) for phase timings
and how to compare runs.

```sh
engine/tools/run_benchmark.sh run-test demo --workload mixed --oltp-threads 4 --olap-threads 2 --duration-secs 60 --warmup-secs 5
```

Runs the OLTP/OLAP/micro-insert measurement workload against an already-provisioned instance. Each invocation writes its own timestamped `results/r<timestamp>/{results.json,queries.log}` under the run directory without reloading the dataset or replacing credentials and scope files. TPC-C updates warehouse rows; micro-insert adds orders. These writes persist across runs.

`--workload` accepts `mixed` (default), `tpcc`, `tpch`, or `micro-insert` (an isolated single-thread INSERT-latency microbenchmark, useful for measuring load/insert path changes in isolation).

The captured `EXPLAIN ANALYZE` plans for all six built-in TPC-C/TPC-H queries
are in [`benchmark-query-plans.md`](benchmark-query-plans.md).

## Instance Metadata & the `--size-gb`/`--oltp-threads` Coupling

`generate_and_load_data`'s warehouse count is derived from `size_gb`/`oltp_threads` at **provision** time, and the OLTP measurement threads target warehouses using the *same* derivation — so `run-test`'s `--oltp-threads` must match what `provision` actually used, or OLTP updates would target warehouses that don't exist in the loaded data.

`prdb-bench provision` writes the values it used into `run-dir/provision.meta`. `prdb-bench run-test` reads this back: if `--oltp-threads` is omitted, it defaults to the provisioned value; an explicit value may differ, but cannot exceed the warehouse count in the loaded dataset:

```
prdb-bench: --oltp-threads 999 exceeds the 4 warehouses this --run-dir contains (.../provision.meta); use at most 4 OLTP threads, or provision a dataset with more warehouses
```

## `prdb-bench` CLI Reference

`prdb-bench` has these entry points, dispatched on `argv[1]`:

- **`provision`** — `--address --admin-credentials --prdb-client --run-dir --size-gb --oltp-threads --insert-batch-size --load-threads`. `--run-dir` is required and persistent; `provision` never deletes it.
- **`run-test`** — `--address --admin-credentials --run-dir --oltp-threads --olap-threads --duration-secs --warmup-secs --workload --micro-insert-batch-rows`. `--run-dir` must already be provisioned.
- **`wait-ready`** — checks authenticated gateway and supervisor readiness after a service restart.
- **`verify-load INSTANCE_DIR RUN_DIR`** — checks exact durable row counts for COPY-loaded tables. Run it before `micro-insert`, which intentionally adds orders.
- **`--prepare-sdk-repo <repo-dir> <release-dir>`** — low-level helper that installs a built SQL SDK release into a repository directory; used internally by `install-benchmark-instance.sh`, not normally invoked directly.

`--keep-data` is accepted by `provision`/`run-test` as a deprecated no-op (prints a warning) for backward compatibility — neither subcommand ever deletes `--run-dir`, so there's nothing left for it to control.

## Troubleshooting

**High supervisor memory after a large-batch COPY load**: a single autocommit COPY chunk (e.g. `--insert-batch-size 64000`) commits all of its rows in one redb write transaction, and redb only reclaims an old page version once no live reader still references it. Under many large sequential write transactions against the same long-lived `Database` handle, that reclamation lags behind — the supervisor's resident memory climbs well past the actual data size and plateaus there (bounded, not an unbounded leak; confirmed by direct measurement: a 0.05 GB dataset loaded via 64000-row COPY chunks left the supervisor holding roughly 1.3 GB, almost entirely anonymous memory rather than page-cache-backed file data). Smaller batches commit more often but each commit's backlog contribution is much smaller, so the net total is lower — e.g. the same dataset loaded with `--insert-batch-size 1000` plateaus around 1.3 GB total versus ~4.3 GB at `--insert-batch-size 64000` on a 0.1 GB dataset. `provision` now runs `prdb-maintain compact` automatically after the load (see above) to reclaim this; `--skip-compact` leaves it in place. The redb page cache itself also has a separate, unrelated default of 1 GiB (now capped at 128 MiB here via `--storage-cache-bytes`, see `prdb-supervisor --help`) that applied unconditionally regardless of `--memory-max-bytes`.

**cgroup delegation**: both `start`/`update` need a writable, delegated cgroup v2 parent exposing `cpu`/`memory`/`pids` controllers, same as the sandboxed integration tests in [`plans/sql-library/SANDBOX_TEST.md`](../plans/sql-library/SANDBOX_TEST.md) and AGENTS.md. This is rootless *after* systemd delegates a subtree — don't run from a desktop application scope.

**Benchmark instances never run the supervisor under Landlock confinement**, unlike `install-user-instance.sh`'s personal-instance template. Each worker the supervisor spawns sets up its own user/mount/PID namespaces via a `pre_exec` hook that writes `/proc/self/{setgroups,uid_map,gid_map}` *before* that worker's own Landlock ruleset is applied (`engine/src/linux_sandbox.rs`, `enter_worker_namespaces`). Until that per-worker ruleset takes effect, the worker is still bound by whatever Landlock policy its parent (the supervisor) already has — and `/proc/self` resolves per-process, so no rule added to the supervisor's own policy ahead of time could ever cover a not-yet-spawned worker's distinct `/proc/<pid>/*` paths. Landlock-confining the supervisor process itself is therefore incompatible with its own worker sandboxing: DDL still works (it never spawns a worker), but every real query fails with a generic `{"code":"unavailable",...}` once the supervisor runs under Landlock. `install-benchmark-instance.sh`'s supervisor unit uses `with_delegated_cgroup.sh` alone (no `prdb-landlock-run` wrapper) for exactly this reason; the gateway (which never spawns workers) keeps its own Landlock confinement.

**`SpillError::InvalidScratchRoot` under Landlock**: if you do add Landlock confinement to a process that opens its own spill/scratch directory with `O_DIRECTORY`, make sure the directory's Landlock grant includes `LANDLOCK_READ_DIR`, not just file-content read/write access — `allow_writable` (`engine/src/linux_sandbox.rs`) grants both as of this change; a narrower grant built only from `allow_read`/`allow_read_write_file` would not.

**Gateway connection-rate limits**: `prdb-bench provision` issues ~170 DDL statements, each over its own fresh TCP connection. The gateway's default `--connections-per-ip` (60/minute) and worker pool (32 workers / 64-deep queue) are far too small for that burst; `install-benchmark-instance.sh` explicitly raises these (`--connections-per-ip 10000 --workers 64 --queue-capacity 256`, matching what the benchmark always needed). If you hand-roll a gateway launch and see intermittent `ConnectionReset`/`{"code":"unavailable",...}` errors during provisioning, check these flags first.

**`delete` may leave a residual directory**: the SQL SDK repository marks its installed library files read-only for integrity. `contrib/remove-user-instance.sh`'s `rm -rf` can't remove those without a prior `chmod -R u+w` on the instance's state directory. If `delete` reports `Permission denied` for files under `.../sdk-repo/`, the systemd units and config are still removed (the instance disappears from `list`); run `chmod -R u+w ~/.local/state/prdb/instances/bench-<name> && rm -rf` on the leftover directory to finish cleanup.

**Port conflicts**: `start --port` must be free, and `--control-port` (default `port + 1`) must differ from it and also be free.
