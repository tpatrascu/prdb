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

Each analytical worker runs Q1, Q6, and Q13 in order and waits for each
request to finish before starting the next. A Q1 started during warmup can
still be running when the measurement window closes. With one analytical
worker, that can leave Q6 and Q13 without any measured samples.

Use `prdb-client interactive-sql` with the benchmark users and scopes to
capture `EXPLAIN ANALYZE`. The sequential scan's `scan_cols` and
`batch_bytes` fields measure the actual executor responses. Compare the
results of the ordinary SELECT statements too. The engine's plan timings and
the benchmark client's end-to-end timings measure different intervals.

## First baseline windows

The disposable 1 GiB fixture contained 4,880,644 `lineitem` rows. The baseline
used the instrumentation from `9c80c902` and the SQL SDK installed before the
scan changes. These windows used a 5-second warmup, a 128 MiB redb cache, and
one worker per active workload class. All six statements completed without
errors in the 360-second mixed window.

| Query | Isolated count | Isolated p50 | Mixed count | Mixed p50 | Mixed p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `tpcc_new_order_read` | 307 | 61.535 ms | 921 | 125.857 ms | 178.673 ms |
| `tpcc_order_status` | 308 | 61.651 ms | 921 | 125.170 ms | 177.336 ms |
| `tpcc_payment_update` | 307 | 62.988 ms | 920 | 128.931 ms | 185.141 ms |
| `tpch_q13_join` | 4 | 112.048 ms | 1 | 269.655 ms | 269.655 ms |
| `tpch_q1_agg` | 4 | 13.053 s | 1 | 84.194 s | 84.194 s |
| `tpch_q6_scan` | 5 | 13.829 s | 1 | 148.091 s | 148.091 s |

The isolated TPC-C and TPC-H windows were 60 and 120 seconds, respectively.
Mixed TPC-C throughput was 7.67 successful completions per second inside the
window. One new-order request and the measured Q1 completed during drain.
Correlated server logs attribute 84.178 s for Q1 and 148.080 s for Q6 to worker
execution and result relay. Commit took 8.6 ms and 5.1 ms, respectively.

The 360-second window and three 900-second repeats produced ten measured
completions each for Q1 and Q6. The pooled p50 was 129.756 s for Q1 and
138.667 s for Q6. Mixed TPC-C throughput ranged from 6.67 to 7.67 successful
completions per second during the measurement windows. No request errors
were logged during warmup, measurement, or drain.

The [fixture generator](../engine/src/bin/prdb-bench.rs) assigns every
`lineitem` a discount of 0.05 and a quantity of 5, 10, 15, or 20. Every row
therefore qualifies for Q6. The baseline's sequential scan reads the table,
the filter admits every row, and `SUM` returns `1,220,161,000.00`. This
fixture gives a filter index no rows to skip.

The baseline Q13 returned 20 groups but omitted orders 4, 6, 11, and 14.
Separate interactive SQL probes confirmed that the orders exist and that
order 4 has four lineitems. The limited index scan returned its candidates
in row-ID order, so the streaming join could stop before reaching some of
the smallest keys. The optimized-build comparison checks that Q13 returns
orders 1 through 20, each with a count of four.
