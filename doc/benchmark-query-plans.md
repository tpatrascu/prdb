# Benchmark Query Plans

This document records `EXPLAIN ANALYZE` output for the six SQL statements in
[`engine/src/bin/prdb-bench.rs`](../engine/src/bin/prdb-bench.rs)'s `mixed`
workload. The plans below were captured on 2026-12-01 from the provisioned
`demo` benchmark instance using `prdb-client interactive-sql`.

The instance metadata reported a 1 GiB target dataset; the run that prompted
this capture used `--workload mixed --oltp-threads 1 --olap-threads 1
--duration-secs 360 --warmup-secs 5`. Plans are specific to this dataset,
catalog/index state, workload profile, and build. In particular, index IDs and
cost estimates may change after reprovisioning or changing the planner.

## Capturing the Plans

The capture wraps each benchmark statement in `EXPLAIN ANALYZE` and submits it
through the authenticated interactive SQL client with the benchmark user's
scope. The operational profile uses a 60-second deadline; the analytical
profile uses 600 seconds for its full-table scans.

```sh
RUN_DIR="$HOME/.local/state/prdb/instances/bench-demo/bench-run"
mkdir -p "$RUN_DIR/plan-capture"
sed 's/^/EXPLAIN ANALYZE /' "$RUN_DIR/queries/tpch_q1_agg.sql" \
  > "$RUN_DIR/plan-capture/tpch_q1_agg.sql"
"$HOME/.local/state/prdb/instances/bench-demo/bin/prdb-client" interactive-sql \
  --address 127.0.0.1:15432 \
  --credentials "$RUN_DIR/olap.creds" \
  --default-user bench_olap_user \
  --sql-file "$RUN_DIR/plan-capture/tpch_q1_agg.sql" \
  --schema bench \
  --scope "$RUN_DIR/olap.scope" \
  --deadline-ms 600000 \
  --workload analytical
```

`EXPLAIN ANALYZE` executes the wrapped statement. The TPC-C payment statement
below is an `UPDATE`, so capturing it applies one normal benchmark update to
`bench.warehouse` (`w_id = 1`).

## TPC-C Queries

### `tpcc_new_order_read`

```sql
SELECT i_id, i_name, i_price FROM item WHERE i_id = 1 LIMIT 1;
```

```text
Limit limit=1 (cost=35.0 rows=1) (actual time=5.412ms rows=1)
-> Project (cost=35.0 rows=1) (actual time=0.000ms rows=0)
  -> IndexPointScan on item (idx=d7df48bc) (cost=35.0 rows=1) (actual time=0.964ms rows=1 ipc=1)
Planning Time: 10.122 ms
Execution Time: 5.412 ms
```

### `tpcc_order_status`

```sql
SELECT d_id, d_w_id, d_next_o_id FROM district WHERE d_w_id = 1 LIMIT 10;
```

```text
Limit limit=10 (cost=37.5 rows=10) (actual time=4.121ms rows=10)
-> Project (cost=37.5 rows=50) (actual time=0.000ms rows=0)
  -> IndexRangeScan on district (idx=907a8f77) (cost=37.5 rows=50) (actual time=1.465ms rows=10 ipc=1)
Planning Time: 7.201 ms
Execution Time: 4.121 ms
```

### `tpcc_payment_update`

```sql
UPDATE warehouse SET w_ytd = w_ytd + 10.00 WHERE w_id = 1;
```

```text
Update on warehouse (actual time=4.597ms rows=0)
-> IndexPointScan on warehouse (idx=1cba825d) (cost=35.0 rows=1) (actual time=0.592ms rows=1 ipc=1)
Planning Time: 7.414 ms
Execution Time: 4.597 ms
```

## TPC-H Queries

### `tpch_q13_join`

```sql
SELECT o.o_orderkey, COUNT(*) FROM h_orders AS o
INNER JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey
GROUP BY o.o_orderkey ORDER BY o.o_orderkey ASC LIMIT 20;
```

```text
Limit limit=20 (cost=115.0 rows=20) (actual time=53.945ms rows=20)
-> StreamAggregate (cost=115.0 rows=20) (actual time=0.000ms rows=0)
  -> IndexNestedLoopJoin inner=lineitem (idx=d0374a8e) (cost=111.0 rows=80) (actual time=30.445ms rows=81 ipc=1)
    -> IndexOrderedScan on h_orders (idx=65ae1db7, limit=20) (cost=36.0 rows=20) (actual time=15.222ms rows=24 ipc=1)
Planning Time: 7.864 ms
Execution Time: 53.945 ms
```

### `tpch_q1_agg`

```sql
SELECT l_returnflag, l_linestatus, COUNT(*), SUM(l_quantity), AVG(l_extendedprice)
FROM lineitem
GROUP BY l_returnflag, l_linestatus
ORDER BY l_returnflag ASC
LIMIT 10;
```

```text
TopNHeap limit=10 (cost=390.0 rows=10) (actual time=11167.584ms rows=1)
-> HashAggregate spill=off (cost=380.0 rows=200) (actual time=0.000ms rows=0)
  -> SeqScan on lineitem (cols=4) (cost=330.0 rows=1000) (actual time=11166.313ms rows=0 ipc=4767 batches=4767)
Planning Time: 4.852 ms
Execution Time: 11167.584 ms
```

### `tpch_q6_scan`

```sql
SELECT SUM(l_extendedprice) FROM lineitem
WHERE l_discount >= 0.04 AND l_quantity <= 25.00;
```

```text
HashAggregate spill=off (cost=392.5 rows=50) (actual time=11224.060ms rows=1)
-> Filter (cost=380.0 rows=250) (actual time=0.000ms rows=0)
  -> SeqScan on lineitem (cols=3) (cost=330.0 rows=1000) (actual time=11222.158ms rows=0 ipc=4767 batches=4767)
Planning Time: 4.391 ms
Execution Time: 11224.060 ms
```

The `actual time`, `ipc`, and `batches` fields are values reported by the
engine's SQL profiler. `EXPLAIN ANALYZE` adds instrumentation and submits each
statement separately; its timings should not be treated as the same measure as
the mixed benchmark's end-to-end client latency percentiles. For example, the
preceding 360-second mixed run reported Q1 at about 101.5 seconds and Q6 at
about 102.5 seconds end to end, while the isolated profiler runs below reported
about 11.2 seconds of engine execution for each query.
