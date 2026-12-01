# Measuring benchmark latency

`run-test` includes a query in the latency distribution if the worker starts
it during the measurement window. `Drained` counts those requests that finish
after the window closes, including errors. Requests started during warmup
still appear in `queries.log` with `measured=false`.

The client logs connect/auth, upload/seal, receipt sync, and START through
result drain in microseconds. The START phase includes receipt work other than
sync and any outcome reconciliation. Phases accumulate across retries.
End-to-end latency also includes SQL encoding and retry backoff. Per-call
invocation IDs match the IDs in the server timing log.

Install a disposable benchmark instance with
`contrib/install-benchmark-instance.sh --copy-timings` to capture
`copy_launch`, `prdb_work`, and `copy_commit` in its `supervisor.log`.
`prdb_work` measures worker observation and provisional result relay, and
`copy_commit` includes the wait for redb's writer lock. These diagnostics
apply to SQL queries as well as COPY. Use the same setting throughout a
comparison. The histogram delta printed at the end of the run includes warmup
and drain and applies to all traffic against the instance during that period.

## Comparing scan changes

Use the same provisioned instance, pinned release profile, and dataset for
each build. Record the hashes of the supervisor, executor, benchmark client,
and SQL SDK before each trial. Keep benchmark state on local storage as
described in the [repository test setup](../AGENTS.md#test-data-outside-the-nfs-checkout).

Run `tpcc` and `tpch` in isolation, then run `mixed` with one worker of
each class. Use the same warmup and measurement windows for each comparison.
Keep the 360-second run for comparison with the original benchmark, then
repeat long enough to collect at least ten measured completions each for Q1
and Q6. Compare actual counts and latencies in `queries.log`, since
percentiles from one or two completions do not describe the tail.

Use `prdb-client interactive-sql` with the benchmark users and scopes to
capture `EXPLAIN ANALYZE`. The sequential scan's `scan_cols` and
`batch_bytes` fields measure the actual executor responses. Compare the
results of the ordinary SELECT statements too. The engine's plan timings and
the benchmark client's end-to-end timings measure different intervals.
