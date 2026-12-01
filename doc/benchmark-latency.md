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
