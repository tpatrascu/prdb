#include "sql_ast_internal.h"
#include "executor_scan_internal.h"
#include "prdb_sdk_sql_result_v1.h"
#include "prdb_sdk_sql_dispatch_v1.h"
#include "prdb_sdk_planner_v1.h"
#include "prdb_sdk_optimizer_plan_v1.h"
#include "prdb_sdk_batch_v1.h"
#include "prdb_sdk_sql_spill_sort_v1.h"
#include "prdb_sdk_sql_spill_join_v1.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EXEC_RESP_BYTES UINT64_C(1048576)
#define EXEC_REQ_BYTES PRDB_QUERY_MAX_IPC_REQUEST_BYTES

/* --- Portable 128-bit big-endian signed helpers (no __int128 in TinyCC) --- */

static void be128_neg(const uint8_t a[16], uint8_t out[16]) {
    uint16_t carry = 1;
    for (int i = 15; i >= 0; --i) {
        uint16_t v = (uint16_t)(uint8_t)(~a[i]) + carry;
        out[i] = (uint8_t)(v & 0xff);
        carry = v >> 8;
    }
}

static void be128_from_i64(int64_t v, uint8_t out[16]) {
    uint8_t fill = v < 0 ? 0xff : 0x00;
    memset(out, fill, 8);
    uint64_t u = (uint64_t)v;
    for (int i = 0; i < 8; ++i) out[8 + i] = (uint8_t)(u >> (56 - i * 8));
}

static void be128_add(uint8_t acc[16], const uint8_t b[16]) {
    uint16_t carry = 0;
    for (int i = 15; i >= 0; --i) {
        uint16_t s = (uint16_t)acc[i] + b[i] + carry;
        acc[i] = (uint8_t)(s & 0xff);
        carry = s >> 8;
    }
}

static void be128_mul_u32_signed(uint8_t a[16], uint32_t m) {
    int neg = (a[0] & 0x80) != 0;
    uint8_t mag[16];
    if (neg) be128_neg(a, mag); else memcpy(mag, a, 16);
    uint64_t carry = 0;
    for (int i = 15; i >= 0; --i) {
        uint64_t p = (uint64_t)mag[i] * m + carry;
        mag[i] = (uint8_t)(p & 0xff);
        carry = p >> 8;
    }
    if (neg) be128_neg(mag, a); else memcpy(a, mag, 16);
}

static void be128_div_u32_signed(uint8_t a[16], uint32_t d) {
    int neg = (a[0] & 0x80) != 0;
    uint8_t mag[16];
    if (neg) be128_neg(a, mag); else memcpy(mag, a, 16);
    uint64_t rem = 0;
    for (int i = 0; i < 16; ++i) {
        uint64_t cur = (rem << 8) | mag[i];
        mag[i] = (uint8_t)(cur / d);
        rem = cur % d;
    }
    if (neg) be128_neg(mag, a); else memcpy(a, mag, 16);
}

/* --- Materialized row-table representation --- */

typedef struct mat_row {
    prdb_sdk_value_v1 *cells;
    uint8_t row_handle[16];
    uint8_t has_handle;
} mat_row;

typedef struct mat_table {
    prdb_sdk_sql_column_shape_v1 *cols;
    uint32_t col_count;
    mat_row *rows;
    uint32_t row_count;
    uint32_t row_cap;
    prdb_sql_arena arena; /* owns copied cell byte payloads & col names */
} mat_table;

static void mat_table_init(mat_table *t, size_t max_bytes) {
    memset(t, 0, sizeof(*t));
    prdb_sql_arena_init(&t->arena, max_bytes);
}

static void mat_table_free(mat_table *t) {
    if (t == NULL) return;
    free(t->cols);
    free(t->rows);
    prdb_sql_arena_free(&t->arena);
    memset(t, 0, sizeof(*t));
}

static int mat_table_append_row(mat_table *t, const prdb_sdk_value_v1 *vals,
                                const uint8_t *handle) {
    if (t->row_count == t->row_cap) {
        uint32_t ncap = t->row_cap == 0 ? 64 : t->row_cap * 2;
        mat_row *nr = (mat_row *)realloc(t->rows, ncap * sizeof(mat_row));
        if (nr == NULL) return 0;
        t->rows = nr;
        t->row_cap = ncap;
    }
    prdb_sdk_value_v1 *cells = (prdb_sdk_value_v1 *)prdb_sql_arena_alloc(
        &t->arena,
        t->col_count == 0 ? sizeof(prdb_sdk_value_v1)
                          : t->col_count * sizeof(prdb_sdk_value_v1),
        8);
    if (cells == NULL) return 0;
    for (uint32_t c = 0; c < t->col_count; ++c) {
        cells[c] = vals[c];
        if (vals[c].state == PRDB_SDK_VALUE_STATE_VALUE &&
            vals[c].data_len > 0 && vals[c].data != NULL) {
            uint8_t *buf = (uint8_t *)prdb_sql_arena_alloc(
                &t->arena, (size_t)vals[c].data_len, 1);
            if (buf == NULL) return 0;
            memcpy(buf, vals[c].data, (size_t)vals[c].data_len);
            cells[c].data = buf;
        }
    }
    mat_row *r = &t->rows[t->row_count++];
    r->cells = cells;
    if (handle != NULL) {
        memcpy(r->row_handle, handle, 16);
        r->has_handle = 1;
    } else {
        r->has_handle = 0;
    }
    return 1;
}

typedef struct sql_profile_node {
    char op_name[48];
    char detail[128];
    uint8_t has_est;
    double est_rows;
    double est_cost;
    uint64_t actual_rows;
    uint64_t elapsed_ns;
    uint64_t ipc_calls;
    uint64_t batches;
    uint64_t batch_bytes;
    uint32_t scan_cols;
    uint64_t spilled_bytes;
    uint32_t depth;
} sql_profile_node;

typedef struct sql_profiler {
    sql_profile_node nodes[PRDB_SDK_OPTIMIZER_MAX_PHYSICAL_NODES];
    uint32_t node_count;
    uint8_t analyze;
    uint64_t plan_ns;
    uint64_t exec_ns;
} sql_profiler;

static uint64_t prof_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int32_t prof_add_node(sql_profiler *p, uint32_t depth,
                             const char *op_name, const char *detail,
                             uint8_t has_est, double est_rows,
                             double est_cost) {
    if (p == NULL || p->node_count >= PRDB_SDK_OPTIMIZER_MAX_PHYSICAL_NODES)
        return -1;
    uint32_t idx = p->node_count++;
    sql_profile_node *n = &p->nodes[idx];
    memset(n, 0, sizeof(*n));
    snprintf(n->op_name, sizeof(n->op_name), "%s", op_name ? op_name : "Op");
    if (detail != NULL) {
        snprintf(n->detail, sizeof(n->detail), "%s", detail);
    }
    n->has_est = has_est;
    n->est_rows = est_rows;
    n->est_cost = est_cost;
    n->depth = depth;
    return (int32_t)idx;
}

static const char *phys_op_name(uint8_t tag) {
    switch (tag) {
    case PRDB_OPTIMIZER_PHYSICAL_OP_SEQ_SCAN: return "SeqScan";
    case PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_POINT_SCAN: return "IndexPointScan";
    case PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_MULTI_POINT_SCAN: return "IndexMultiPointScan";
    case PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_RANGE_SCAN: return "IndexRangeScan";
    case PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_ORDERED_SCAN: return "IndexOrderedScan";
    case PRDB_OPTIMIZER_PHYSICAL_OP_COVERING_INDEX_SCAN: return "CoveringIndexScan";
    case PRDB_OPTIMIZER_PHYSICAL_OP_EMPTY_RESULT: return "EmptyResult";
    case PRDB_OPTIMIZER_PHYSICAL_OP_FILTER: return "Filter";
    case PRDB_OPTIMIZER_PHYSICAL_OP_PROJECT: return "Project";
    case PRDB_OPTIMIZER_PHYSICAL_OP_LIMIT: return "Limit";
    case PRDB_OPTIMIZER_PHYSICAL_OP_HASH_JOIN: return "HashJoin";
    case PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_NESTED_LOOP_JOIN: return "IndexNestedLoopJoin";
    case PRDB_OPTIMIZER_PHYSICAL_OP_MERGE_JOIN: return "MergeJoin";
    case PRDB_OPTIMIZER_PHYSICAL_OP_HASH_AGGREGATE: return "HashAggregate";
    case PRDB_OPTIMIZER_PHYSICAL_OP_STREAM_AGGREGATE: return "StreamAggregate";
    case PRDB_OPTIMIZER_PHYSICAL_OP_SORT: return "Sort";
    case PRDB_OPTIMIZER_PHYSICAL_OP_TOPN_HEAP: return "TopNHeap";
    case PRDB_OPTIMIZER_PHYSICAL_OP_DELETE: return "Delete";
    case PRDB_OPTIMIZER_PHYSICAL_OP_UPDATE: return "Update";
    default: return "UnknownOp";
    }
}

static void prof_populate_from_plan_node(
    sql_profiler *p, const prdb_sdk_optimizer_unified_plan_v1 *plan,
    uint16_t idx, uint32_t depth, int32_t *plan_to_prof) {
    if (p == NULL || plan == NULL || idx >= plan->node_count || depth > 32)
        return;
    const prdb_sdk_optimizer_physical_node_v1 *n = &plan->nodes[idx];
    char detail[128] = {0};
    if (n->relation_name != NULL && n->relation_name_len > 0) {
        int rlen = n->relation_name_len > 48 ? 48 : (int)n->relation_name_len;
        if (n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_POINT_SCAN ||
            n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_RANGE_SCAN ||
            n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_ORDERED_SCAN ||
            n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_COVERING_INDEX_SCAN ||
            n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_MULTI_POINT_SCAN) {
            if (n->has_limit) {
                snprintf(detail, sizeof(detail),
                         "on %.*s (idx=%02x%02x%02x%02x, limit=%u)",
                         rlen, (const char *)n->relation_name,
                         n->index_id[0], n->index_id[1], n->index_id[2],
                         n->index_id[3], n->limit);
            } else {
                snprintf(detail, sizeof(detail),
                         "on %.*s (idx=%02x%02x%02x%02x)",
                         rlen, (const char *)n->relation_name,
                         n->index_id[0], n->index_id[1], n->index_id[2],
                         n->index_id[3]);
            }
        } else if (n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_NESTED_LOOP_JOIN) {
            snprintf(detail, sizeof(detail),
                     "inner=%.*s (idx=%02x%02x%02x%02x)",
                     rlen, (const char *)n->relation_name,
                     n->index_id[0], n->index_id[1], n->index_id[2],
                     n->index_id[3]);
        } else {
            snprintf(detail, sizeof(detail), "on %.*s (cols=%u)",
                     rlen, (const char *)n->relation_name,
                     n->scan_column_count);
        }
    } else if (n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_LIMIT ||
               n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_TOPN_HEAP) {
        snprintf(detail, sizeof(detail), "limit=%u", n->limit);
    } else if (n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_HASH_JOIN ||
               n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_HASH_AGGREGATE ||
               n->op_tag == PRDB_OPTIMIZER_PHYSICAL_OP_SORT) {
        snprintf(detail, sizeof(detail), "spill=%s",
                 n->allow_spill ? "allowed" : "off");
    }
    int32_t pi = prof_add_node(p, depth, phys_op_name(n->op_tag), detail,
                               n->has_cost, n->est_rows, n->est_cost);
    if (plan_to_prof != NULL) plan_to_prof[idx] = pi;

    switch (n->op_tag) {
    case PRDB_OPTIMIZER_PHYSICAL_OP_FILTER:
    case PRDB_OPTIMIZER_PHYSICAL_OP_PROJECT:
    case PRDB_OPTIMIZER_PHYSICAL_OP_LIMIT:
    case PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_NESTED_LOOP_JOIN:
    case PRDB_OPTIMIZER_PHYSICAL_OP_HASH_AGGREGATE:
    case PRDB_OPTIMIZER_PHYSICAL_OP_STREAM_AGGREGATE:
    case PRDB_OPTIMIZER_PHYSICAL_OP_SORT:
    case PRDB_OPTIMIZER_PHYSICAL_OP_TOPN_HEAP:
    case PRDB_OPTIMIZER_PHYSICAL_OP_DELETE:
    case PRDB_OPTIMIZER_PHYSICAL_OP_UPDATE:
        prof_populate_from_plan_node(p, plan, n->left_child, depth + 1,
                                     plan_to_prof);
        break;
    case PRDB_OPTIMIZER_PHYSICAL_OP_HASH_JOIN:
    case PRDB_OPTIMIZER_PHYSICAL_OP_MERGE_JOIN:
        prof_populate_from_plan_node(p, plan, n->left_child, depth + 1,
                                     plan_to_prof);
        prof_populate_from_plan_node(p, plan, n->right_child, depth + 1,
                                     plan_to_prof);
        break;
    default:
        break;
    }
}

typedef struct cte_entry {
    const uint8_t *name;
    uint32_t name_len;
    mat_table data;
} cte_entry;

typedef struct exec_ctx {
    const prdb_host_api_v1 *host;
    const uint8_t *schema;
    uint32_t schema_len;
    const prdb_sdk_value_v1 *params;
    uint32_t param_count;
    const prdb_sdk_sql_parameter_metadata_v1 *param_meta;
    prdb_sdk_workload_budgets_v1 budgets;
    uint8_t *resp_buf;
    uint8_t *batch_buf;
    uint8_t *req_buf;
    uint8_t *result_buf;
    cte_entry *ctes;
    uint32_t cte_count;
    sql_profiler *profiler;
    uint64_t ipc_calls;
    uint64_t batches_fetched;
    uint64_t batch_bytes;
    uint64_t scan_rows_delivered;
    uint64_t spilled_bytes;
} exec_ctx;

static int bytes_ieq(const uint8_t *a, uint32_t alen, const uint8_t *b,
                     uint32_t blen) {
    if (alen != blen) return 0;
    for (uint32_t i = 0; i < alen; ++i) {
        uint8_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + ('a' - 'A'));
        if (ca != cb) return 0;
    }
    return 1;
}

/* --- Subquery cache --- */

typedef struct subq_cache_entry {
    const prdb_sql_select_ast *ast;
    mat_table result;
} subq_cache_entry;

typedef struct subq_runtime {
    exec_ctx *ec;
    subq_cache_entry *cache;
    uint32_t cache_count;
    uint32_t cache_cap;
} subq_runtime;

static int expr_has_outer_ref(const prdb_sql_expr *e);

static int select_has_outer_ref(const prdb_sql_select_ast *s) {
    if (s == NULL) return 0;
    for (uint32_t i = 0; i < s->item_count; ++i) {
        if (!s->items[i].is_star && expr_has_outer_ref(s->items[i].expr))
            return 1;
    }
    if (expr_has_outer_ref(s->where_expr)) return 1;
    for (uint32_t i = 0; i < s->group_by_count; ++i) {
        if (expr_has_outer_ref(s->group_by[i])) return 1;
    }
    if (expr_has_outer_ref(s->having_expr)) return 1;
    for (uint32_t i = 0; i < s->order_by_count; ++i) {
        if (expr_has_outer_ref(s->order_by[i].expr)) return 1;
    }
    return 0;
}

static int expr_has_outer_ref(const prdb_sql_expr *e) {
    if (e == NULL) return 0;
    switch (e->kind) {
        case PRDB_SQL_EXPR_COLUMN:
            return e->u.col.scope_depth > 0;
        case PRDB_SQL_EXPR_UNARY:
            return expr_has_outer_ref(e->u.unary.operand);
        case PRDB_SQL_EXPR_BINARY:
            return expr_has_outer_ref(e->u.binary.left) ||
                   expr_has_outer_ref(e->u.binary.right);
        case PRDB_SQL_EXPR_BETWEEN:
            return expr_has_outer_ref(e->u.between.expr) ||
                   expr_has_outer_ref(e->u.between.low) ||
                   expr_has_outer_ref(e->u.between.high);
        case PRDB_SQL_EXPR_IN_LIST:
            if (expr_has_outer_ref(e->u.in_list.expr)) return 1;
            for (uint32_t i = 0; i < e->u.in_list.item_count; ++i) {
                if (expr_has_outer_ref(e->u.in_list.items[i])) return 1;
            }
            return 0;
        case PRDB_SQL_EXPR_CASE:
            if (expr_has_outer_ref(e->u.case_expr.operand)) return 1;
            for (uint32_t i = 0; i < e->u.case_expr.branch_count; ++i) {
                if (expr_has_outer_ref(e->u.case_expr.when_exprs[i]) ||
                    expr_has_outer_ref(e->u.case_expr.then_exprs[i]))
                    return 1;
            }
            return expr_has_outer_ref(e->u.case_expr.else_expr);
        case PRDB_SQL_EXPR_EXTRACT:
            return expr_has_outer_ref(e->u.extract.arg);
        case PRDB_SQL_EXPR_SUBSTRING:
            return expr_has_outer_ref(e->u.substring.str) ||
                   expr_has_outer_ref(e->u.substring.start) ||
                   expr_has_outer_ref(e->u.substring.len);
        case PRDB_SQL_EXPR_COALESCE:
            for (uint32_t i = 0; i < e->u.coalesce.arg_count; ++i) {
                if (expr_has_outer_ref(e->u.coalesce.args[i])) return 1;
            }
            return 0;
        case PRDB_SQL_EXPR_AGGREGATE:
            return expr_has_outer_ref(e->u.agg.arg);
        case PRDB_SQL_EXPR_SUBQUERY:
            return expr_has_outer_ref(e->u.subquery.lhs) ||
                   select_has_outer_ref(e->u.subquery.subquery);
        default:
            return 0;
    }
}

/* --- Forward declarations --- */
static int32_t exec_select_to_table(exec_ctx *ec, prdb_sql_select_ast *sel,
                                    const prdb_sql_eval_scope *outer_scopes,
                                    uint32_t outer_scope_count,
                                    mat_table *out_table);

/* --- Table scan helper --- */

static int32_t scan_base_relation(exec_ctx *ec, const uint8_t *schema,
                                  uint32_t schema_len, const uint8_t *rel_name,
                                  uint32_t rel_len, uint8_t keep_handles,
                                  mat_table *out) {
    prdb_sdk_executor_relation_v1 rel = {0};
    prdb_sdk_sql_column_shape_v1 *cols =
        (prdb_sdk_sql_column_shape_v1 *)calloc(
            PRDB_SDK_SQL_MAX_RELATION_COLUMNS, sizeof(*cols));
    prdb_sdk_value_v1 *cells = (prdb_sdk_value_v1 *)calloc(
        PRDB_SDK_SQL_MAX_RELATION_COLUMNS, sizeof(*cells));
    uint64_t resp_len = 0;
    int32_t status;
    uint8_t cursor[16] = {0};
    uint8_t cursor_open = 0;

    if (cols == NULL || cells == NULL) {
        free(cols);
        free(cells);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    status = prdb_sdk_executor_resolve_relation_v1(
        ec->host, schema, schema_len, rel_name, rel_len, ec->resp_buf,
        EXEC_RESP_BYTES, &resp_len, &rel, sizeof(rel), cols,
        PRDB_SDK_SQL_MAX_RELATION_COLUMNS);
    if (status != PRDB_SDK_EXECUTOR_OK) {
        free(cols);
        free(cells);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    out->col_count = rel.column_count;
    out->cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
        rel.column_count == 0 ? 1 : rel.column_count,
        sizeof(prdb_sdk_sql_column_shape_v1));
    if (out->cols == NULL) {
        free(cols);
        free(cells);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    for (uint32_t c = 0; c < rel.column_count; ++c) {
        out->cols[c] = cols[c];
        out->cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
            &out->arena, cols[c].name, cols[c].name_len);
        if (out->cols[c].name == NULL) {
            free(cols);
            free(cells);
            return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        }
    }

    status = prdb_sdk_executor_open_full_scan_v1(
        ec->host, rel.executor_handle, ec->resp_buf, EXEC_RESP_BYTES, &resp_len,
        cursor);
    if (status != PRDB_SDK_EXECUTOR_OK) {
        free(cols);
        free(cells);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    cursor_open = 1;

    uint32_t max_pages = ec->budgets.sql_exec_max_scan_pages;
    if (max_pages == 0) max_pages = 1000000;
    for (uint32_t page = 0; page < max_pages; ++page) {
        int32_t cancelled = 0;
        status = prdb_sdk_executor_check_cancelled_v1(ec->host, &cancelled);
        if (status != PRDB_SDK_EXECUTOR_OK || cancelled != 0) {
            status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            goto fail;
        }
        prdb_sdk_batch_v1 batch = {0};
        status = prdb_sdk_executor_next_batch_v1(
            ec->host, cursor, PRDB_SDK_BATCH_MAX_ROWS,
            (uint32_t)EXEC_RESP_BYTES, ec->batch_buf, EXEC_RESP_BYTES,
            &resp_len, &batch, sizeof(batch));
        if (status != PRDB_SDK_EXECUTOR_OK) {
            status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            goto fail;
        }
        prdb_sdk_row_iterator_v1 riter = {0};
        if (prdb_sdk_batch_rows_begin_v1(&batch, &riter, sizeof(riter)) !=
            PRDB_SDK_BATCH_OK) {
            status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            goto fail;
        }
        for (uint32_t r = 0; r < batch.row_count; ++r) {
            prdb_sdk_row_v1 row = {0};
            if (prdb_sdk_batch_row_next_v1(&riter, &row, sizeof(row)) !=
                PRDB_SDK_BATCH_OK) {
                status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                goto fail;
            }
            if (row.cell_count != rel.column_count) {
                status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                goto fail;
            }
            prdb_sdk_cell_iterator_v1 citer = {0};
            if (prdb_sdk_row_cells_begin_v1(&row, &citer, sizeof(citer)) !=
                PRDB_SDK_BATCH_OK) {
                status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                goto fail;
            }
            for (uint32_t c = 0; c < rel.column_count; ++c) {
                if (prdb_sdk_cell_next_v1(&citer, &cells[c],
                                          sizeof(cells[c])) !=
                    PRDB_SDK_BATCH_OK) {
                    status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    goto fail;
                }
            }
            if (!mat_table_append_row(
                    out, cells,
                    keep_handles && row.handle != NULL ? row.handle : NULL)) {
                status = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                goto fail;
            }
        }
        if (batch.finished || batch.continuation == NULL) {
            cursor_open = 0;
            break;
        }
        memcpy(cursor, batch.continuation, 16);
    }

    if (cursor_open) {
        prdb_sdk_executor_close_cursor_v1(ec->host, cursor, ec->resp_buf,
                                          EXEC_RESP_BYTES, &resp_len);
    }
    free(cols);
    free(cells);
    return PRDB_SDK_SQL_DISPATCH_OK;

fail:
    if (cursor_open) {
        prdb_sdk_executor_close_cursor_v1(ec->host, cursor, ec->resp_buf,
                                          EXEC_RESP_BYTES, &resp_len);
    }
    free(cols);
    free(cells);
    return status;
}

/* --- Scope & Column Binding --- */

typedef struct table_slice {
    const uint8_t *name;
    uint32_t name_len;
    const uint8_t *alias;
    uint32_t alias_len;
    uint32_t col_offset;
    uint32_t col_count;
} table_slice;

typedef struct bind_scope {
    const prdb_sdk_sql_column_shape_v1 *cols;
    uint32_t col_count;
    const table_slice *tables;
    uint32_t table_count;
} bind_scope;

typedef struct agg_collector {
    prdb_sql_expr **aggs;
    uint32_t count;
    uint32_t cap;
} agg_collector;

typedef struct bind_env {
    const bind_scope *scopes; /* scopes[0] = current, 1.. = outer */
    uint32_t scope_count;
    const prdb_sql_select_item *proj_items;
    uint32_t proj_count;
    agg_collector *aggs;
    uint8_t allow_agg;
} bind_env;

static int32_t infer_expr_type(prdb_sql_expr *e, const bind_env *env,
                               uint32_t *type_out, uint8_t *prec_out,
                               uint8_t *scale_out);

static int32_t bind_expr(prdb_sql_expr *e, bind_env *env) {
    int32_t st;
    if (e == NULL) return PRDB_SDK_SQL_BIND_OK;
    switch (e->kind) {
        case PRDB_SQL_EXPR_NULL:
        case PRDB_SQL_EXPR_BOOL:
        case PRDB_SQL_EXPR_INT:
        case PRDB_SQL_EXPR_DECIMAL:
        case PRDB_SQL_EXPR_STRING:
        case PRDB_SQL_EXPR_DATE:
        case PRDB_SQL_EXPR_TIMESTAMP:
        case PRDB_SQL_EXPR_INTERVAL:
        case PRDB_SQL_EXPR_PARAMETER:
            return PRDB_SDK_SQL_BIND_OK;
        case PRDB_SQL_EXPR_COLUMN: {
            int found = 0;
            for (uint32_t s = 0; s < env->scope_count; ++s) {
                const bind_scope *bs = &env->scopes[s];
                uint32_t hits = 0;
                uint32_t hit_ord = 0;
                if (bs->table_count == 0 && e->u.col.table_name == NULL) {
                    for (uint32_t c = 0; c < bs->col_count; ++c) {
                        if (bytes_ieq(e->u.col.col_name, e->u.col.col_name_len,
                                      bs->cols[c].name, bs->cols[c].name_len)) {
                            ++hits;
                            hit_ord = c;
                        }
                    }
                } else {
                    for (uint32_t t = 0; t < bs->table_count; ++t) {
                        const table_slice *ts = &bs->tables[t];
                        if (e->u.col.table_name != NULL) {
                            int match_t =
                                (ts->alias != NULL &&
                                 bytes_ieq(e->u.col.table_name,
                                           e->u.col.table_name_len, ts->alias,
                                           ts->alias_len)) ||
                                (ts->alias == NULL && ts->name != NULL &&
                                 bytes_ieq(e->u.col.table_name,
                                           e->u.col.table_name_len, ts->name,
                                           ts->name_len));
                            if (!match_t) continue;
                        }
                        for (uint32_t c = 0; c < ts->col_count; ++c) {
                            uint32_t ord = ts->col_offset + c;
                            if (bytes_ieq(e->u.col.col_name,
                                          e->u.col.col_name_len,
                                          bs->cols[ord].name,
                                          bs->cols[ord].name_len)) {
                                ++hits;
                                hit_ord = ord;
                            }
                        }
                    }
                }
                if (hits > 1) return PRDB_SDK_SQL_BIND_AMBIGUOUS_COLUMN;
                if (hits == 1) {
                    e->u.col.scope_depth = s;
                    e->u.col.col_ordinal = hit_ord;
                    e->bound_type = bs->cols[hit_ord].type_code;
                    e->bound_precision = bs->cols[hit_ord].decimal_precision;
                    e->bound_scale = bs->cols[hit_ord].decimal_scale;
                    e->is_bound = 1;
                    found = 1;
                    break;
                }
            }
            if (!found) return PRDB_SDK_SQL_BIND_COLUMN_NOT_FOUND;
            return PRDB_SDK_SQL_BIND_OK;
        }
        case PRDB_SQL_EXPR_UNARY:
            st = bind_expr(e->u.unary.operand, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            return infer_expr_type(e, env, &e->bound_type, &e->bound_precision,
                                   &e->bound_scale);
        case PRDB_SQL_EXPR_BINARY:
            st = bind_expr(e->u.binary.left, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            st = bind_expr(e->u.binary.right, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            return infer_expr_type(e, env, &e->bound_type, &e->bound_precision,
                                   &e->bound_scale);
        case PRDB_SQL_EXPR_BETWEEN:
            st = bind_expr(e->u.between.expr, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            st = bind_expr(e->u.between.low, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            st = bind_expr(e->u.between.high, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            e->bound_type = PRDB_SDK_VALUE_TYPE_BOOLEAN;
            e->is_bound = 1;
            return PRDB_SDK_SQL_BIND_OK;
        case PRDB_SQL_EXPR_IN_LIST:
            st = bind_expr(e->u.in_list.expr, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            for (uint32_t i = 0; i < e->u.in_list.item_count; ++i) {
                st = bind_expr(e->u.in_list.items[i], env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            e->bound_type = PRDB_SDK_VALUE_TYPE_BOOLEAN;
            e->is_bound = 1;
            return PRDB_SDK_SQL_BIND_OK;
        case PRDB_SQL_EXPR_CASE:
            if (e->u.case_expr.operand != NULL) {
                st = bind_expr(e->u.case_expr.operand, env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            for (uint32_t i = 0; i < e->u.case_expr.branch_count; ++i) {
                st = bind_expr(e->u.case_expr.when_exprs[i], env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
                st = bind_expr(e->u.case_expr.then_exprs[i], env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            if (e->u.case_expr.else_expr != NULL) {
                st = bind_expr(e->u.case_expr.else_expr, env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            return infer_expr_type(e, env, &e->bound_type, &e->bound_precision,
                                   &e->bound_scale);
        case PRDB_SQL_EXPR_EXTRACT:
            st = bind_expr(e->u.extract.arg, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            e->bound_type = PRDB_SDK_VALUE_TYPE_INTEGER;
            e->is_bound = 1;
            return PRDB_SDK_SQL_BIND_OK;
        case PRDB_SQL_EXPR_SUBSTRING:
            st = bind_expr(e->u.substring.str, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            st = bind_expr(e->u.substring.start, env);
            if (st != PRDB_SDK_SQL_BIND_OK) return st;
            if (e->u.substring.len != NULL) {
                st = bind_expr(e->u.substring.len, env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            e->bound_type = PRDB_SDK_VALUE_TYPE_TEXT;
            e->is_bound = 1;
            return PRDB_SDK_SQL_BIND_OK;
        case PRDB_SQL_EXPR_COALESCE:
            for (uint32_t i = 0; i < e->u.coalesce.arg_count; ++i) {
                st = bind_expr(e->u.coalesce.args[i], env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            return infer_expr_type(e, env, &e->bound_type, &e->bound_precision,
                                   &e->bound_scale);
        case PRDB_SQL_EXPR_AGGREGATE: {
            if (!env->allow_agg || env->aggs == NULL)
                return PRDB_SDK_SQL_BIND_INVALID_STATEMENT;
            if (e->u.agg.arg != NULL) {
                uint8_t prev = env->allow_agg;
                env->allow_agg = 0;
                st = bind_expr(e->u.agg.arg, env);
                env->allow_agg = prev;
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            if (env->aggs->count == env->aggs->cap) {
                uint32_t ncap = env->aggs->cap == 0 ? 8 : env->aggs->cap * 2;
                prdb_sql_expr **na = (prdb_sql_expr **)realloc(
                    env->aggs->aggs, ncap * sizeof(*na));
                if (na == NULL) return PRDB_SDK_SQL_BIND_INVALID_ARGUMENT;
                env->aggs->aggs = na;
                env->aggs->cap = ncap;
            }
            e->u.agg.bound_agg_index = env->aggs->count;
            env->aggs->aggs[env->aggs->count++] = e;
            return infer_expr_type(e, env, &e->bound_type, &e->bound_precision,
                                   &e->bound_scale);
        }
        case PRDB_SQL_EXPR_SUBQUERY:
            if (e->u.subquery.lhs != NULL) {
                st = bind_expr(e->u.subquery.lhs, env);
                if (st != PRDB_SDK_SQL_BIND_OK) return st;
            }
            /* Subquery itself is bound/executed when evaluated or pre-bound */
            e->bound_type =
                e->u.subquery.subq_kind == PRDB_SQL_SUBQ_SCALAR
                    ? PRDB_SDK_VALUE_TYPE_DECIMAL /* refined at runtime */
                    : PRDB_SDK_VALUE_TYPE_BOOLEAN;
            e->is_bound = 1;
            return PRDB_SDK_SQL_BIND_OK;
    }
    return PRDB_SDK_SQL_BIND_OK;
}

static int32_t infer_expr_type(prdb_sql_expr *e, const bind_env *env,
                               uint32_t *type_out, uint8_t *prec_out,
                               uint8_t *scale_out) {
    (void)env;
    *prec_out = 0;
    *scale_out = 0;
    if (e == NULL) { *type_out = 0; return PRDB_SDK_SQL_BIND_OK; }
    switch (e->kind) {
        case PRDB_SQL_EXPR_NULL: *type_out = 0; break;
        case PRDB_SQL_EXPR_BOOL: *type_out = PRDB_SDK_VALUE_TYPE_BOOLEAN; break;
        case PRDB_SQL_EXPR_INT: *type_out = PRDB_SDK_VALUE_TYPE_BIGINT; break;
        case PRDB_SQL_EXPR_DECIMAL:
            *type_out = PRDB_SDK_VALUE_TYPE_DECIMAL;
            *prec_out = e->u.dec_val.precision;
            *scale_out = e->u.dec_val.scale;
            break;
        case PRDB_SQL_EXPR_STRING: *type_out = PRDB_SDK_VALUE_TYPE_TEXT; break;
        case PRDB_SQL_EXPR_DATE: *type_out = PRDB_SDK_VALUE_TYPE_DATE; break;
        case PRDB_SQL_EXPR_TIMESTAMP:
            *type_out = PRDB_SDK_VALUE_TYPE_TIMESTAMPTZ;
            break;
        case PRDB_SQL_EXPR_COLUMN:
            *type_out = e->bound_type;
            *prec_out = e->bound_precision;
            *scale_out = e->bound_scale;
            break;
        case PRDB_SQL_EXPR_UNARY:
            if (e->u.unary.op == PRDB_SQL_UOP_NOT ||
                e->u.unary.op == PRDB_SQL_UOP_IS_NULL ||
                e->u.unary.op == PRDB_SQL_UOP_IS_NOT_NULL) {
                *type_out = PRDB_SDK_VALUE_TYPE_BOOLEAN;
            } else {
                uint32_t t = 0;
                uint8_t p = 0, s = 0;
                infer_expr_type(e->u.unary.operand, env, &t, &p, &s);
                *type_out = t;
                *prec_out = p;
                *scale_out = s;
            }
            break;
        case PRDB_SQL_EXPR_BINARY: {
            prdb_sql_bin_op op = e->u.binary.op;
            if (op == PRDB_SQL_BOP_AND || op == PRDB_SQL_BOP_OR ||
                op == PRDB_SQL_BOP_EQ || op == PRDB_SQL_BOP_NE ||
                op == PRDB_SQL_BOP_LT || op == PRDB_SQL_BOP_LE ||
                op == PRDB_SQL_BOP_GT || op == PRDB_SQL_BOP_GE ||
                op == PRDB_SQL_BOP_LIKE || op == PRDB_SQL_BOP_NOT_LIKE) {
                *type_out = PRDB_SDK_VALUE_TYPE_BOOLEAN;
                break;
            }
            if ((op == PRDB_SQL_BOP_ADD || op == PRDB_SQL_BOP_SUB) &&
                e->u.binary.right->kind == PRDB_SQL_EXPR_INTERVAL) {
                *type_out = PRDB_SDK_VALUE_TYPE_DATE;
                break;
            }
            uint32_t lt = 0, rt = 0;
            uint8_t lp = 0, ls = 0, rp = 0, rs = 0;
            infer_expr_type(e->u.binary.left, env, &lt, &lp, &ls);
            infer_expr_type(e->u.binary.right, env, &rt, &rp, &rs);
            if (lt == PRDB_SDK_VALUE_TYPE_DECIMAL ||
                rt == PRDB_SDK_VALUE_TYPE_DECIMAL) {
                *type_out = PRDB_SDK_VALUE_TYPE_DECIMAL;
                *prec_out = 38;
                if (op == PRDB_SQL_BOP_MUL) {
                    uint8_t sum_s = (uint8_t)(ls + rs);
                    *scale_out = sum_s > 38 ? 38 : sum_s;
                } else if (op == PRDB_SQL_BOP_DIV) {
                    *scale_out = 6;
                } else {
                    *scale_out = ls > rs ? ls : rs;
                }
            } else {
                *type_out = PRDB_SDK_VALUE_TYPE_BIGINT;
            }
            break;
        }
        case PRDB_SQL_EXPR_CASE: {
            for (uint32_t i = 0; i < e->u.case_expr.branch_count; ++i) {
                uint32_t tt = 0;
                uint8_t tp = 0, ts = 0;
                infer_expr_type(e->u.case_expr.then_exprs[i], env, &tt, &tp,
                                &ts);
                if (tt != 0) {
                    *type_out = tt;
                    *prec_out = tp;
                    *scale_out = ts;
                    break;
                }
            }
            if (*type_out == 0 && e->u.case_expr.else_expr != NULL) {
                infer_expr_type(e->u.case_expr.else_expr, env, type_out,
                                prec_out, scale_out);
            }
            break;
        }
        case PRDB_SQL_EXPR_EXTRACT:
            *type_out = PRDB_SDK_VALUE_TYPE_INTEGER;
            break;
        case PRDB_SQL_EXPR_SUBSTRING:
            *type_out = PRDB_SDK_VALUE_TYPE_TEXT;
            break;
        case PRDB_SQL_EXPR_COALESCE:
            for (uint32_t i = 0; i < e->u.coalesce.arg_count; ++i) {
                uint32_t tt = 0;
                uint8_t tp = 0, ts = 0;
                infer_expr_type(e->u.coalesce.args[i], env, &tt, &tp, &ts);
                if (tt != 0) {
                    *type_out = tt;
                    *prec_out = tp;
                    *scale_out = ts;
                    break;
                }
            }
            break;
        case PRDB_SQL_EXPR_AGGREGATE: {
            uint32_t ak = e->u.agg.agg_kind;
            if (ak == PRDB_SDK_SQL_AGGREGATE_COUNT_STAR ||
                ak == PRDB_SDK_SQL_AGGREGATE_COUNT_COLUMN) {
                *type_out = PRDB_SDK_VALUE_TYPE_BIGINT;
            } else if (ak == PRDB_SDK_SQL_AGGREGATE_AVG) {
                uint32_t at = 0;
                uint8_t ap = 0, as = 0;
                infer_expr_type(e->u.agg.arg, env, &at, &ap, &as);
                *type_out = PRDB_SDK_VALUE_TYPE_DECIMAL;
                *prec_out = 38;
                if (at == PRDB_SDK_VALUE_TYPE_DECIMAL) {
                    uint8_t r = as + 6;
                    if (r < 6) r = 6;
                    if (ap >= as && r > (uint8_t)(38 - (ap - as)))
                        r = (uint8_t)(38 - (ap - as));
                    *scale_out = r;
                } else {
                    *scale_out = 6;
                }
            } else if (ak == PRDB_SDK_SQL_AGGREGATE_SUM) {
                uint32_t at = 0;
                uint8_t ap = 0, as = 0;
                infer_expr_type(e->u.agg.arg, env, &at, &ap, &as);
                if (at == PRDB_SDK_VALUE_TYPE_DECIMAL) {
                    *type_out = PRDB_SDK_VALUE_TYPE_DECIMAL;
                    *prec_out = 38;
                    *scale_out = as;
                } else {
                    *type_out = PRDB_SDK_VALUE_TYPE_BIGINT;
                }
            } else {
                infer_expr_type(e->u.agg.arg, env, type_out, prec_out,
                                scale_out);
            }
            break;
        }
        default:
            *type_out = e->bound_type;
            *prec_out = e->bound_precision;
            *scale_out = e->bound_scale;
            break;
    }
    e->bound_type = *type_out;
    e->bound_precision = *prec_out;
    e->bound_scale = *scale_out;
    e->is_bound = 1;
    return PRDB_SDK_SQL_BIND_OK;
}

/* --- Hash & Equality for Join / Group / Distinct --- */

static uint64_t hash_value(const prdb_sdk_value_v1 *v, uint8_t dec_scale) {
    (void)dec_scale;
    uint64_t h = 14695981039346656037ULL;
    if (v->state == PRDB_SDK_VALUE_STATE_NULL) return h ^ 0x9e3779b97f4a7c15ULL;
    uint32_t tc = v->type_code;
    if (tc == PRDB_SDK_VALUE_TYPE_SMALLINT ||
        tc == PRDB_SDK_VALUE_TYPE_INTEGER || tc == PRDB_SDK_VALUE_TYPE_BIGINT) {
        int64_t iv = 0;
        if (tc == PRDB_SDK_VALUE_TYPE_SMALLINT) {
            int16_t s16 = 0;
            prdb_sdk_value_get_smallint_v1(v, &s16);
            iv = s16;
        } else if (tc == PRDB_SDK_VALUE_TYPE_INTEGER) {
            int32_t s32 = 0;
            prdb_sdk_value_get_integer_v1(v, &s32);
            iv = s32;
        } else {
            prdb_sdk_value_get_bigint_v1(v, &iv);
        }
        uint64_t u = (uint64_t)iv;
        for (int i = 0; i < 8; ++i) {
            h ^= (uint8_t)(u >> (i * 8));
            h *= 1099511628211ULL;
        }
        return h;
    }
    for (uint64_t i = 0; i < v->data_len; ++i) {
        h ^= v->data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int values_equal_for_key(const prdb_sdk_value_v1 *a,
                                const prdb_sdk_value_v1 *b, uint8_t scale,
                                int null_eq) {
    if (a->state == PRDB_SDK_VALUE_STATE_NULL ||
        b->state == PRDB_SDK_VALUE_STATE_NULL) {
        return null_eq && a->state == b->state;
    }
    if ((a->type_code == PRDB_SDK_VALUE_TYPE_SMALLINT ||
         a->type_code == PRDB_SDK_VALUE_TYPE_INTEGER ||
         a->type_code == PRDB_SDK_VALUE_TYPE_BIGINT) &&
        (b->type_code == PRDB_SDK_VALUE_TYPE_SMALLINT ||
         b->type_code == PRDB_SDK_VALUE_TYPE_INTEGER ||
         b->type_code == PRDB_SDK_VALUE_TYPE_BIGINT)) {
        int64_t ia = 0, ib = 0;
        if (a->type_code == PRDB_SDK_VALUE_TYPE_SMALLINT) {
            int16_t x = 0; prdb_sdk_value_get_smallint_v1(a, &x); ia = x;
        } else if (a->type_code == PRDB_SDK_VALUE_TYPE_INTEGER) {
            int32_t x = 0; prdb_sdk_value_get_integer_v1(a, &x); ia = x;
        } else {
            prdb_sdk_value_get_bigint_v1(a, &ia);
        }
        if (b->type_code == PRDB_SDK_VALUE_TYPE_SMALLINT) {
            int16_t x = 0; prdb_sdk_value_get_smallint_v1(b, &x); ib = x;
        } else if (b->type_code == PRDB_SDK_VALUE_TYPE_INTEGER) {
            int32_t x = 0; prdb_sdk_value_get_integer_v1(b, &x); ib = x;
        } else {
            prdb_sdk_value_get_bigint_v1(b, &ib);
        }
        return ia == ib;
    }
    prdb_sdk_value_v1 va = *a, vb = *b;
    if ((va.type_code == PRDB_SDK_VALUE_TYPE_TEXT ||
         va.type_code == PRDB_SDK_VALUE_TYPE_VARCHAR) &&
        (vb.type_code == PRDB_SDK_VALUE_TYPE_TEXT ||
         vb.type_code == PRDB_SDK_VALUE_TYPE_VARCHAR)) {
        va.type_code = PRDB_SDK_VALUE_TYPE_TEXT;
        vb.type_code = PRDB_SDK_VALUE_TYPE_TEXT;
    }
    uint32_t truth = 0;
    if (prdb_sdk_sql_compare_v1(&va, &vb, PRDB_SDK_SQL_COMPARE_EQUAL, scale,
                                scale, &truth) != PRDB_SDK_SQL_EVAL_OK) {
        return 0;
    }
    return truth == PRDB_SDK_SQL_TRUTH_TRUE;
}

/* --- Join Execution --- */

static void collect_conjuncts(prdb_sql_expr *e, prdb_sql_expr ***out,
                              uint32_t *count, uint32_t *cap) {
    if (e == NULL) return;
    if (e->kind == PRDB_SQL_EXPR_BINARY && e->u.binary.op == PRDB_SQL_BOP_AND) {
        collect_conjuncts(e->u.binary.left, out, count, cap);
        collect_conjuncts(e->u.binary.right, out, count, cap);
        return;
    }
    if (*count == *cap) {
        uint32_t ncap = *cap == 0 ? 8 : *cap * 2;
        prdb_sql_expr **na =
            (prdb_sql_expr **)realloc(*out, ncap * sizeof(*na));
        if (na == NULL) return;
        *out = na;
        *cap = ncap;
    }
    (*out)[(*count)++] = e;
}

static int expr_side_mask(const prdb_sql_expr *e, uint32_t left_cols) {
    if (e == NULL) return 0;
    switch (e->kind) {
        case PRDB_SQL_EXPR_COLUMN:
            if (e->u.col.scope_depth > 0) return 0;
            return e->u.col.col_ordinal < left_cols ? 1 : 2;
        case PRDB_SQL_EXPR_UNARY:
            return expr_side_mask(e->u.unary.operand, left_cols);
        case PRDB_SQL_EXPR_BINARY:
            return expr_side_mask(e->u.binary.left, left_cols) |
                   expr_side_mask(e->u.binary.right, left_cols);
        case PRDB_SQL_EXPR_BETWEEN:
            return expr_side_mask(e->u.between.expr, left_cols) |
                   expr_side_mask(e->u.between.low, left_cols) |
                   expr_side_mask(e->u.between.high, left_cols);
        case PRDB_SQL_EXPR_CASE: {
            int m = expr_side_mask(e->u.case_expr.operand, left_cols);
            for (uint32_t i = 0; i < e->u.case_expr.branch_count; ++i) {
                m |= expr_side_mask(e->u.case_expr.when_exprs[i], left_cols);
                m |= expr_side_mask(e->u.case_expr.then_exprs[i], left_cols);
            }
            return m | expr_side_mask(e->u.case_expr.else_expr, left_cols);
        }
        default:
            return 3;
    }
}

static int32_t eval_subquery_cb(void *vctx, const prdb_sql_expr *subq_expr,
                                const prdb_sql_eval_row_set *outer_ctx,
                                prdb_sql_owned_val *out) {
    subq_runtime *rt = (subq_runtime *)vctx;
    const prdb_sql_select_ast *sub = subq_expr->u.subquery.subquery;
    mat_table *res = NULL;
    mat_table local_res;
    int cached = 0;

    if (!select_has_outer_ref(sub)) {
        for (uint32_t i = 0; i < rt->cache_count; ++i) {
            if (rt->cache[i].ast == sub) {
                res = &rt->cache[i].result;
                cached = 1;
                break;
            }
        }
    }
    if (!cached) {
        mat_table_init(&local_res, 16 * 1024 * 1024);
        if (exec_select_to_table(rt->ec, (prdb_sql_select_ast *)sub,
                                 outer_ctx->scopes, outer_ctx->scope_count,
                                 &local_res) != PRDB_SDK_SQL_DISPATCH_OK) {
            mat_table_free(&local_res);
            return PRDB_SDK_SQL_EVAL_INVALID_ARGUMENT;
        }
        if (!select_has_outer_ref(sub)) {
            if (rt->cache_count == rt->cache_cap) {
                uint32_t ncap = rt->cache_cap == 0 ? 8 : rt->cache_cap * 2;
                subq_cache_entry *nc = (subq_cache_entry *)realloc(
                    rt->cache, ncap * sizeof(*nc));
                if (nc == NULL) {
                    mat_table_free(&local_res);
                    return PRDB_SDK_SQL_EVAL_INVALID_ARGUMENT;
                }
                rt->cache = nc;
                rt->cache_cap = ncap;
            }
            subq_cache_entry *ce = &rt->cache[rt->cache_count++];
            ce->ast = sub;
            ce->result = local_res;
            res = &ce->result;
            cached = 1;
        } else {
            res = &local_res;
        }
    }

    int32_t status = PRDB_SDK_SQL_EVAL_OK;
    prdb_sql_subquery_kind sk = subq_expr->u.subquery.subq_kind;
    if (sk == PRDB_SQL_SUBQ_EXISTS || sk == PRDB_SQL_SUBQ_NOT_EXISTS) {
        uint8_t b = res->row_count > 0 ? 1 : 0;
        if (sk == PRDB_SQL_SUBQ_NOT_EXISTS) b = !b;
        prdb_sql_owned_val_free(out);
        out->inline_buf[0] = b;
        out->val = (prdb_sdk_value_v1){
            sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
            PRDB_SDK_VALUE_STATE_VALUE, PRDB_SDK_VALUE_TYPE_BOOLEAN,
            out->inline_buf, 1};
    } else if (sk == PRDB_SQL_SUBQ_SCALAR) {
        if (res->row_count == 0) {
            prdb_sql_owned_val_free(out);
            out->val = (prdb_sdk_value_v1){
                sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
        } else if (res->row_count > 1 || res->col_count == 0) {
            status = PRDB_SDK_SQL_EVAL_INVALID_ARGUMENT;
        } else {
            const prdb_sdk_value_v1 *v = &res->rows[0].cells[0];
            ((prdb_sql_expr *)subq_expr)->bound_type = res->cols[0].type_code;
            ((prdb_sql_expr *)subq_expr)->bound_scale = res->cols[0].decimal_scale;
            if (v->state == PRDB_SDK_VALUE_STATE_NULL) {
                prdb_sql_owned_val_free(out);
                out->val = *v;
            } else {
                prdb_sql_owned_val_free(out);
                if (v->data_len <= sizeof(out->inline_buf)) {
                    memcpy(out->inline_buf, v->data, (size_t)v->data_len);
                    out->val = *v;
                    out->val.data = out->inline_buf;
                } else {
                    out->heap_buf = (uint8_t *)malloc((size_t)v->data_len);
                    if (out->heap_buf == NULL) {
                        status = PRDB_SDK_SQL_EVAL_INVALID_ARGUMENT;
                    } else {
                        memcpy(out->heap_buf, v->data, (size_t)v->data_len);
                        out->val = *v;
                        out->val.data = out->heap_buf;
                    }
                }
            }
        }
    } else {
        /* IN / NOT IN */
        prdb_sql_owned_val lv = {0};
        status = prdb_sql_eval_expr_v1(subq_expr->u.subquery.lhs, outer_ctx, &lv);
        if (status == PRDB_SDK_SQL_EVAL_OK) {
            if (lv.val.state == PRDB_SDK_VALUE_STATE_NULL) {
                prdb_sql_owned_val_free(out);
                out->val = (prdb_sdk_value_v1){
                    sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                    PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
            } else {
                uint8_t matched = 0, saw_null = 0;
                uint8_t sc = res->col_count > 0 ? res->cols[0].decimal_scale : 0;
                for (uint32_t r = 0; r < res->row_count; ++r) {
                    const prdb_sdk_value_v1 *rv = &res->rows[r].cells[0];
                    if (rv->state == PRDB_SDK_VALUE_STATE_NULL) {
                        saw_null = 1;
                    } else if (values_equal_for_key(&lv.val, rv, sc, 0)) {
                        matched = 1;
                        break;
                    }
                }
                prdb_sql_owned_val_free(out);
                if (!matched && saw_null) {
                    out->val = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
                } else {
                    uint8_t ans = sk == PRDB_SQL_SUBQ_NOT_IN ? !matched : matched;
                    out->inline_buf[0] = ans;
                    out->val = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_VALUE, PRDB_SDK_VALUE_TYPE_BOOLEAN,
                        out->inline_buf, 1};
                }
            }
        }
        prdb_sql_owned_val_free(&lv);
    }

    if (!cached) mat_table_free(&local_res);
    return status;
}

static int32_t materialize_from_ref(exec_ctx *ec, const prdb_sql_table_ref *ref,
                                    const prdb_sql_eval_scope *outer_scopes,
                                    uint32_t outer_scope_count,
                                    mat_table *out_table,
                                    table_slice **slices_out,
                                    uint32_t *slice_count_out) {
    if (ref->kind == PRDB_SQL_TREF_BASE) {
        /* Check CTEs first (only if no explicit schema) */
        if (ref->u.base.schema == NULL) {
            for (uint32_t i = 0; i < ec->cte_count; ++i) {
                if (bytes_ieq(ref->u.base.name, ref->u.base.name_len,
                              ec->ctes[i].name, ec->ctes[i].name_len)) {
                    const mat_table *ct = &ec->ctes[i].data;
                    out_table->col_count = ct->col_count;
                    out_table->cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
                        ct->col_count == 0 ? 1 : ct->col_count,
                        sizeof(prdb_sdk_sql_column_shape_v1));
                    if (out_table->cols == NULL)
                        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                    for (uint32_t c = 0; c < ct->col_count; ++c) {
                        out_table->cols[c] = ct->cols[c];
                        out_table->cols[c].name =
                            (const uint8_t *)prdb_sql_arena_strdup(
                                &out_table->arena, ct->cols[c].name,
                                ct->cols[c].name_len);
                    }
                    for (uint32_t r = 0; r < ct->row_count; ++r) {
                        if (!mat_table_append_row(out_table, ct->rows[r].cells,
                                                  NULL))
                            return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                    }
                    table_slice *sl = (table_slice *)calloc(1, sizeof(*sl));
                    if (sl == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                    sl->name = ref->u.base.name;
                    sl->name_len = ref->u.base.name_len;
                    sl->alias = ref->u.base.alias;
                    sl->alias_len = ref->u.base.alias_len;
                    sl->col_offset = 0;
                    sl->col_count = out_table->col_count;
                    *slices_out = sl;
                    *slice_count_out = 1;
                    return PRDB_SDK_SQL_DISPATCH_OK;
                }
            }
        }
        const uint8_t *sc =
            ref->u.base.schema != NULL ? ref->u.base.schema : ec->schema;
        uint32_t sc_len =
            ref->u.base.schema != NULL ? ref->u.base.schema_len : ec->schema_len;
        int32_t st = scan_base_relation(ec, sc, sc_len, ref->u.base.name,
                                        ref->u.base.name_len, 0, out_table);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) return st;
        table_slice *sl = (table_slice *)calloc(1, sizeof(*sl));
        if (sl == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        sl->name = ref->u.base.name;
        sl->name_len = ref->u.base.name_len;
        sl->alias = ref->u.base.alias;
        sl->alias_len = ref->u.base.alias_len;
        sl->col_offset = 0;
        sl->col_count = out_table->col_count;
        *slices_out = sl;
        *slice_count_out = 1;
        return PRDB_SDK_SQL_DISPATCH_OK;
    }

    if (ref->kind == PRDB_SQL_TREF_SUBQUERY) {
        int32_t st = exec_select_to_table(ec, ref->u.subq.subquery,
                                          outer_scopes, outer_scope_count,
                                          out_table);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) return st;
        for (uint32_t c = 0;
             c < ref->u.subq.col_alias_count && c < out_table->col_count; ++c) {
            out_table->cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
                &out_table->arena, ref->u.subq.col_aliases[c],
                ref->u.subq.col_alias_lens[c]);
            out_table->cols[c].name_len = ref->u.subq.col_alias_lens[c];
        }
        table_slice *sl = (table_slice *)calloc(1, sizeof(*sl));
        if (sl == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        sl->alias = ref->u.subq.alias;
        sl->alias_len = ref->u.subq.alias_len;
        sl->col_offset = 0;
        sl->col_count = out_table->col_count;
        *slices_out = sl;
        *slice_count_out = 1;
        return PRDB_SDK_SQL_DISPATCH_OK;
    }

    /* Join node */
    mat_table left_t, right_t;
    mat_table_init(&left_t, 64 * 1024 * 1024);
    mat_table_init(&right_t, 64 * 1024 * 1024);
    table_slice *l_slices = NULL, *r_slices = NULL;
    uint32_t l_scnt = 0, r_scnt = 0;
    int32_t st = materialize_from_ref(ec, ref->u.join.left, outer_scopes,
                                      outer_scope_count, &left_t, &l_slices,
                                      &l_scnt);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) {
        mat_table_free(&left_t);
        mat_table_free(&right_t);
        free(l_slices);
        return st;
    }
    st = materialize_from_ref(ec, ref->u.join.right, outer_scopes,
                              outer_scope_count, &right_t, &r_slices, &r_scnt);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) {
        mat_table_free(&left_t);
        mat_table_free(&right_t);
        free(l_slices);
        free(r_slices);
        return st;
    }

    uint32_t total_cols = left_t.col_count + right_t.col_count;
    out_table->col_count = total_cols;
    out_table->cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
        total_cols == 0 ? 1 : total_cols, sizeof(prdb_sdk_sql_column_shape_v1));
    table_slice *all_slices =
        (table_slice *)calloc(l_scnt + r_scnt, sizeof(table_slice));
    if (out_table->cols == NULL || all_slices == NULL) {
        mat_table_free(&left_t);
        mat_table_free(&right_t);
        free(l_slices);
        free(r_slices);
        free(all_slices);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    for (uint32_t c = 0; c < left_t.col_count; ++c) {
        out_table->cols[c] = left_t.cols[c];
        out_table->cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
            &out_table->arena, left_t.cols[c].name, left_t.cols[c].name_len);
    }
    for (uint32_t c = 0; c < right_t.col_count; ++c) {
        out_table->cols[left_t.col_count + c] = right_t.cols[c];
        out_table->cols[left_t.col_count + c].name =
            (const uint8_t *)prdb_sql_arena_strdup(
                &out_table->arena, right_t.cols[c].name,
                right_t.cols[c].name_len);
    }
    for (uint32_t i = 0; i < l_scnt; ++i) all_slices[i] = l_slices[i];
    for (uint32_t i = 0; i < r_scnt; ++i) {
        all_slices[l_scnt + i] = r_slices[i];
        all_slices[l_scnt + i].col_offset += left_t.col_count;
    }
    free(l_slices);
    free(r_slices);
    *slices_out = all_slices;
    *slice_count_out = l_scnt + r_scnt;

    /* Bind ON condition against combined scope */
    bind_scope *scopes =
        (bind_scope *)calloc(1 + outer_scope_count, sizeof(bind_scope));
    if (scopes == NULL) {
        mat_table_free(&left_t);
        mat_table_free(&right_t);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    scopes[0] = (bind_scope){out_table->cols, total_cols, all_slices,
                             l_scnt + r_scnt};
    for (uint32_t i = 0; i < outer_scope_count; ++i) {
        scopes[1 + i] =
            (bind_scope){outer_scopes[i].columns, outer_scopes[i].column_count,
                         NULL, 0};
    }
    bind_env benv = {scopes, 1 + outer_scope_count, NULL, 0, NULL, 0};
    if (ref->u.join.on_cond != NULL) {
        if (bind_expr(ref->u.join.on_cond, &benv) != PRDB_SDK_SQL_BIND_OK) {
            free(scopes);
            mat_table_free(&left_t);
            mat_table_free(&right_t);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
    }
    free(scopes);

    /* Extract equijoin keys from ON condition */
    prdb_sql_expr **conjs = NULL;
    uint32_t conj_cnt = 0, conj_cap = 0;
    collect_conjuncts(ref->u.join.on_cond, &conjs, &conj_cnt, &conj_cap);
    prdb_sql_expr *eq_left = NULL, *eq_right = NULL;
    for (uint32_t i = 0; i < conj_cnt; ++i) {
        prdb_sql_expr *c = conjs[i];
        if (c->kind == PRDB_SQL_EXPR_BINARY &&
            c->u.binary.op == PRDB_SQL_BOP_EQ) {
            int lm = expr_side_mask(c->u.binary.left, left_t.col_count);
            int rm = expr_side_mask(c->u.binary.right, left_t.col_count);
            if (lm == 1 && rm == 2) {
                eq_left = c->u.binary.left;
                eq_right = c->u.binary.right;
                break;
            } else if (lm == 2 && rm == 1) {
                eq_left = c->u.binary.right;
                eq_right = c->u.binary.left;
                break;
            }
        }
    }
    free(conjs);

    prdb_sdk_value_v1 *combined = (prdb_sdk_value_v1 *)calloc(
        total_cols == 0 ? 1 : total_cols, sizeof(prdb_sdk_value_v1));
    prdb_sql_eval_scope *eval_scopes = (prdb_sql_eval_scope *)calloc(
        1 + outer_scope_count, sizeof(prdb_sql_eval_scope));
    if (combined == NULL || eval_scopes == NULL) {
        free(combined);
        free(eval_scopes);
        mat_table_free(&left_t);
        mat_table_free(&right_t);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    eval_scopes[0] = (prdb_sql_eval_scope){out_table->cols, combined, total_cols};
    for (uint32_t i = 0; i < outer_scope_count; ++i)
        eval_scopes[1 + i] = outer_scopes[i];

    subq_runtime sub_rt = {ec, NULL, 0, 0};
    prdb_sql_eval_row_set rctx = {
        eval_scopes, 1 + outer_scope_count, ec->params, ec->param_count,
        ec->param_meta, NULL, 0, eval_subquery_cb, &sub_rt};

    if (eq_left != NULL && eq_right != NULL) {
        /* Build hash table on right_t */
        uint32_t nbuckets = 16;
        while (nbuckets < right_t.row_count * 2) nbuckets *= 2;
        uint32_t *buckets = (uint32_t *)malloc(nbuckets * sizeof(uint32_t));
        uint32_t *next_idx = (uint32_t *)malloc(
            (right_t.row_count == 0 ? 1 : right_t.row_count) * sizeof(uint32_t));
        prdb_sql_owned_val *rkeys = (prdb_sql_owned_val *)calloc(
            right_t.row_count == 0 ? 1 : right_t.row_count,
            sizeof(prdb_sql_owned_val));
        if (buckets == NULL || next_idx == NULL || rkeys == NULL) {
            free(buckets); free(next_idx); free(rkeys);
            free(combined); free(eval_scopes);
            mat_table_free(&left_t); mat_table_free(&right_t);
            return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        }
        memset(buckets, 0xff, nbuckets * sizeof(uint32_t));
        for (uint32_t r = 0; r < right_t.row_count; ++r) {
            if (right_t.col_count > 0) {
                memcpy(combined + left_t.col_count, right_t.rows[r].cells,
                       right_t.col_count * sizeof(prdb_sdk_value_v1));
            }
            if (prdb_sql_eval_expr_v1(eq_right, &rctx, &rkeys[r]) ==
                    PRDB_SDK_SQL_EVAL_OK &&
                rkeys[r].val.state == PRDB_SDK_VALUE_STATE_VALUE) {
                uint64_t h = hash_value(&rkeys[r].val, eq_right->bound_scale);
                uint32_t b = (uint32_t)(h & (nbuckets - 1));
                next_idx[r] = buckets[b];
                buckets[b] = r;
            } else {
                next_idx[r] = UINT32_MAX;
            }
        }
        uint8_t sc = eq_left->bound_scale > eq_right->bound_scale
                         ? eq_left->bound_scale
                         : eq_right->bound_scale;
        for (uint32_t l = 0; l < left_t.row_count; ++l) {
            if (left_t.col_count > 0) {
                memcpy(combined, left_t.rows[l].cells,
                       left_t.col_count * sizeof(prdb_sdk_value_v1));
            }
            prdb_sql_owned_val lk = {0};
            uint8_t matched_any = 0;
            if (prdb_sql_eval_expr_v1(eq_left, &rctx, &lk) ==
                    PRDB_SDK_SQL_EVAL_OK &&
                lk.val.state == PRDB_SDK_VALUE_STATE_VALUE) {
                uint64_t h = hash_value(&lk.val, eq_left->bound_scale);
                uint32_t b = (uint32_t)(h & (nbuckets - 1));
                for (uint32_t r = buckets[b]; r != UINT32_MAX; r = next_idx[r]) {
                    if (!values_equal_for_key(&lk.val, &rkeys[r].val, sc, 0))
                        continue;
                    if (right_t.col_count > 0) {
                        memcpy(combined + left_t.col_count,
                               right_t.rows[r].cells,
                               right_t.col_count * sizeof(prdb_sdk_value_v1));
                    }
                    uint32_t truth = PRDB_SDK_SQL_TRUTH_TRUE;
                    if (ref->u.join.on_cond != NULL) {
                        if (prdb_sql_eval_truth_v1(ref->u.join.on_cond, &rctx,
                                                   &truth) !=
                            PRDB_SDK_SQL_EVAL_OK) {
                            prdb_sql_owned_val_free(&lk);
                            for (uint32_t k = 0; k < right_t.row_count; ++k)
                                prdb_sql_owned_val_free(&rkeys[k]);
                            free(buckets); free(next_idx); free(rkeys);
                            free(combined); free(eval_scopes);
                            mat_table_free(&left_t); mat_table_free(&right_t);
                            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                        }
                    }
                    if (truth == PRDB_SDK_SQL_TRUTH_TRUE) {
                        matched_any = 1;
                        if (!mat_table_append_row(out_table, combined, NULL)) {
                            prdb_sql_owned_val_free(&lk);
                            for (uint32_t k = 0; k < right_t.row_count; ++k)
                                prdb_sql_owned_val_free(&rkeys[k]);
                            free(buckets); free(next_idx); free(rkeys);
                            free(combined); free(eval_scopes);
                            mat_table_free(&left_t); mat_table_free(&right_t);
                            return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                        }
                    }
                }
            }
            prdb_sql_owned_val_free(&lk);
            if (!matched_any &&
                ref->u.join.join_kind == PRDB_SQL_JOIN_LEFT_OUTER) {
                for (uint32_t c = 0; c < right_t.col_count; ++c) {
                    combined[left_t.col_count + c] = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
                }
                if (!mat_table_append_row(out_table, combined, NULL)) {
                    for (uint32_t k = 0; k < right_t.row_count; ++k)
                        prdb_sql_owned_val_free(&rkeys[k]);
                    free(buckets); free(next_idx); free(rkeys);
                    free(combined); free(eval_scopes);
                    mat_table_free(&left_t); mat_table_free(&right_t);
                    return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                }
            }
        }
        for (uint32_t k = 0; k < right_t.row_count; ++k)
            prdb_sql_owned_val_free(&rkeys[k]);
        free(buckets);
        free(next_idx);
        free(rkeys);
    } else {
        /* Nested loop join */
        for (uint32_t l = 0; l < left_t.row_count; ++l) {
            if (left_t.col_count > 0) {
                memcpy(combined, left_t.rows[l].cells,
                       left_t.col_count * sizeof(prdb_sdk_value_v1));
            }
            uint8_t matched_any = 0;
            for (uint32_t r = 0; r < right_t.row_count; ++r) {
                if (right_t.col_count > 0) {
                    memcpy(combined + left_t.col_count, right_t.rows[r].cells,
                           right_t.col_count * sizeof(prdb_sdk_value_v1));
                }
                uint32_t truth = PRDB_SDK_SQL_TRUTH_TRUE;
                if (ref->u.join.on_cond != NULL) {
                    if (prdb_sql_eval_truth_v1(ref->u.join.on_cond, &rctx,
                                               &truth) != PRDB_SDK_SQL_EVAL_OK) {
                        free(combined); free(eval_scopes);
                        mat_table_free(&left_t); mat_table_free(&right_t);
                        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    }
                }
                if (truth == PRDB_SDK_SQL_TRUTH_TRUE) {
                    matched_any = 1;
                    if (!mat_table_append_row(out_table, combined, NULL)) {
                        free(combined); free(eval_scopes);
                        mat_table_free(&left_t); mat_table_free(&right_t);
                        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                    }
                }
            }
            if (!matched_any &&
                ref->u.join.join_kind == PRDB_SQL_JOIN_LEFT_OUTER) {
                for (uint32_t c = 0; c < right_t.col_count; ++c) {
                    combined[left_t.col_count + c] = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
                }
                if (!mat_table_append_row(out_table, combined, NULL)) {
                    free(combined); free(eval_scopes);
                    mat_table_free(&left_t); mat_table_free(&right_t);
                    return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                }
            }
        }
    }

    for (uint32_t i = 0; i < sub_rt.cache_count; ++i)
        mat_table_free(&sub_rt.cache[i].result);
    free(sub_rt.cache);
    free(combined);
    free(eval_scopes);
    mat_table_free(&left_t);
    mat_table_free(&right_t);
    return PRDB_SDK_SQL_DISPATCH_OK;
}

/* --- Sort Comparator --- */

typedef struct sort_row_item {
    uint32_t row_idx;
    prdb_sql_owned_val *keys;
} sort_row_item;

static const prdb_sql_order_spec *g_sort_specs = NULL;
static uint32_t g_sort_spec_count = 0;

static int cmp_sort_items(const void *va, const void *vb) {
    const sort_row_item *a = (const sort_row_item *)va;
    const sort_row_item *b = (const sort_row_item *)vb;
    for (uint32_t i = 0; i < g_sort_spec_count; ++i) {
        const prdb_sdk_value_v1 *ka = &a->keys[i].val;
        const prdb_sdk_value_v1 *kb = &b->keys[i].val;
        int a_null = ka->state == PRDB_SDK_VALUE_STATE_NULL;
        int b_null = kb->state == PRDB_SDK_VALUE_STATE_NULL;
        if (a_null && b_null) continue;
        if (a_null || b_null) {
            int nulls_first = g_sort_specs[i].nulls_first
                                  ? 1
                                  : (g_sort_specs[i].nulls_last
                                         ? 0
                                         : (g_sort_specs[i].descending ? 1 : 0));
            return (a_null ? -1 : 1) * (nulls_first ? 1 : -1);
        }
        uint8_t sc = g_sort_specs[i].expr->bound_scale;
        int cmp = 0;
        if (values_equal_for_key(ka, kb, sc, 0)) continue;
        prdb_sdk_value_v1 l = *ka, r = *kb;
        if ((l.type_code == PRDB_SDK_VALUE_TYPE_TEXT ||
             l.type_code == PRDB_SDK_VALUE_TYPE_VARCHAR) &&
            (r.type_code == PRDB_SDK_VALUE_TYPE_TEXT ||
             r.type_code == PRDB_SDK_VALUE_TYPE_VARCHAR)) {
            l.type_code = PRDB_SDK_VALUE_TYPE_TEXT;
            r.type_code = PRDB_SDK_VALUE_TYPE_TEXT;
        }
        uint32_t lt = 0;
        if (prdb_sdk_sql_compare_v1(&l, &r, PRDB_SDK_SQL_COMPARE_LESS, sc, sc,
                                    &lt) == PRDB_SDK_SQL_EVAL_OK) {
            cmp = (lt == PRDB_SDK_SQL_TRUTH_TRUE) ? -1 : 1;
        }
        if (cmp != 0) {
            return g_sort_specs[i].descending ? -cmp : cmp;
        }
    }
    return a->row_idx < b->row_idx ? -1 : (a->row_idx > b->row_idx ? 1 : 0);
}

/* --- Streaming & Spill Execution Helpers --- */

static int is_cte_ref(const exec_ctx *ec, const prdb_sql_table_ref *ref) {
    if (ref == NULL || ref->kind != PRDB_SQL_TREF_BASE ||
        ref->u.base.schema != NULL) {
        return 0;
    }
    for (uint32_t i = 0; i < ec->cte_count; ++i) {
        if (bytes_ieq(ref->u.base.name, ref->u.base.name_len,
                      ec->ctes[i].name, ec->ctes[i].name_len)) {
            return 1;
        }
    }
    return 0;
}

static int32_t resolve_base_relation_meta(
    exec_ctx *ec, const uint8_t *schema, uint32_t schema_len,
    const uint8_t *rel_name, uint32_t rel_len,
    prdb_sdk_executor_relation_v1 *rel_out, mat_table *meta_out,
    uint8_t (**column_ids_out)[16]) {
    prdb_sdk_sql_column_shape_v1 *cols =
        (prdb_sdk_sql_column_shape_v1 *)calloc(
            PRDB_SDK_SQL_MAX_RELATION_COLUMNS, sizeof(*cols));
    if (cols == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    uint8_t (*column_ids)[16] = NULL;
    if (column_ids_out != NULL) {
        column_ids = prdb_sql_arena_alloc(
            &meta_out->arena, PRDB_SDK_SQL_MAX_RELATION_COLUMNS * 16u, 1);
        if (column_ids == NULL) {
            free(cols);
            return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        }
    }
    uint64_t resp_len = 0;
    int32_t status = prdb_executor_resolve_relation_with_ids(
        ec->host, schema, schema_len, rel_name, rel_len, ec->resp_buf,
        EXEC_RESP_BYTES, &resp_len, rel_out, sizeof(*rel_out), cols,
        PRDB_SDK_SQL_MAX_RELATION_COLUMNS, column_ids);
    if (status != PRDB_SDK_EXECUTOR_OK) {
        free(cols);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    meta_out->col_count = rel_out->column_count;
    meta_out->cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
        rel_out->column_count == 0 ? 1 : rel_out->column_count,
        sizeof(prdb_sdk_sql_column_shape_v1));
    if (meta_out->cols == NULL) {
        free(cols);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    for (uint32_t c = 0; c < rel_out->column_count; ++c) {
        meta_out->cols[c] = cols[c];
        meta_out->cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
            &meta_out->arena, cols[c].name, cols[c].name_len);
        if (meta_out->cols[c].name == NULL) {
            free(cols);
            return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        }
    }
    free(cols);
    if (column_ids_out != NULL) *column_ids_out = column_ids;
    return PRDB_SDK_SQL_DISPATCH_OK;
}

typedef int32_t (*stream_row_consumer_fn)(void *ctx,
                                          const prdb_sdk_value_v1 *cells,
                                          uint32_t col_count,
                                          uint8_t *stop_out);

typedef struct scan_projection {
    const uint8_t (*column_ids)[16];
    const uint16_t *ordinals;
    uint16_t count;
} scan_projection;

typedef struct base_scan_stream {
    exec_ctx *ec;
    uint8_t cursor[16];
    uint8_t cursor_open;
    uint8_t eof;
    uint32_t col_count;
    scan_projection projection;
    uint32_t max_pages;
    uint32_t page_idx;
    uint8_t *batch_buf;
    prdb_sdk_batch_v1 batch;
    prdb_sdk_row_iterator_v1 riter;
    uint32_t row_idx;
    prdb_sdk_value_v1 *cells;
} base_scan_stream;

static int32_t base_scan_stream_open_projected(
    exec_ctx *ec, const prdb_sdk_executor_relation_v1 *rel,
    const scan_projection *projection, base_scan_stream *s) {
    memset(s, 0, sizeof(*s));
    s->ec = ec;
    s->col_count = rel->column_count;
    if (projection != NULL) s->projection = *projection;
    s->max_pages = ec->budgets.sql_exec_max_scan_pages;
    if (s->max_pages == 0) s->max_pages = 1000000;
    s->batch_buf = (uint8_t *)malloc(EXEC_RESP_BYTES);
    s->cells = (prdb_sdk_value_v1 *)calloc(
        rel->column_count == 0 ? 1 : rel->column_count,
        sizeof(prdb_sdk_value_v1));
    if (s->batch_buf == NULL || s->cells == NULL) {
        free(s->batch_buf);
        free(s->cells);
        s->batch_buf = NULL;
        s->cells = NULL;
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    uint64_t resp_len = 0;
    if (prdb_executor_open_projected_scan(
            ec->host, rel->executor_handle, s->projection.column_ids,
            s->projection.count, ec->req_buf, EXEC_REQ_BYTES, ec->resp_buf,
            EXEC_RESP_BYTES, &resp_len, s->cursor) != PRDB_SDK_EXECUTOR_OK) {
        free(s->batch_buf);
        free(s->cells);
        s->batch_buf = NULL;
        s->cells = NULL;
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    if (s->projection.count != 0) {
        /* Any unexpected access to an omitted ordinal must fail closed. */
        for (uint32_t c = 0; c < s->col_count; ++c) {
            s->cells[c].struct_size = sizeof(s->cells[c]);
            s->cells[c].abi_version = PRDB_SDK_VALUE_ABI_V1_VERSION;
            s->cells[c].state = PRDB_SDK_VALUE_STATE_REDACTED;
        }
    }
    s->cursor_open = 1;
    return PRDB_SDK_SQL_DISPATCH_OK;
}

static int32_t base_scan_stream_open(exec_ctx *ec,
                                     const prdb_sdk_executor_relation_v1 *rel,
                                     base_scan_stream *s) {
    return base_scan_stream_open_projected(ec, rel, NULL, s);
}

static void base_scan_stream_close(base_scan_stream *s) {
    if (s->cursor_open) {
        uint64_t resp_len = 0;
        prdb_sdk_executor_close_cursor_v1(s->ec->host, s->cursor,
                                          s->ec->resp_buf, EXEC_RESP_BYTES,
                                          &resp_len);
        s->cursor_open = 0;
    }
    free(s->batch_buf);
    free(s->cells);
    s->batch_buf = NULL;
    s->cells = NULL;
}

static int32_t base_scan_stream_next(base_scan_stream *s, uint8_t *has_row_out) {
    *has_row_out = 0;
    while (!s->eof) {
        if (s->row_idx >= s->batch.row_count) {
            if (!s->cursor_open) {
                s->eof = 1;
                break;
            }
            if (s->page_idx >= s->max_pages) {
                return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            }
            if ((s->page_idx & 15U) == 0U) {
                int32_t cancelled = 0;
                if (prdb_sdk_executor_check_cancelled_v1(s->ec->host,
                                                         &cancelled) !=
                        PRDB_SDK_EXECUTOR_OK ||
                    cancelled != 0) {
                    return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                }
            }
            uint64_t resp_len = 0;
            if (prdb_sdk_executor_next_batch_v1(
                    s->ec->host, s->cursor, PRDB_SDK_BATCH_MAX_ROWS,
                    (uint32_t)EXEC_RESP_BYTES, s->batch_buf, EXEC_RESP_BYTES,
                    &resp_len, &s->batch, sizeof(s->batch)) !=
                PRDB_SDK_EXECUTOR_OK) {
                return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
            ++s->ec->ipc_calls;
            ++s->ec->batches_fetched;
            if (s->ec->profiler != NULL) {
                s->ec->batch_bytes += resp_len;
                s->ec->scan_rows_delivered += s->batch.row_count;
            }
            ++s->page_idx;
            s->row_idx = 0;
            if (prdb_sdk_batch_rows_begin_v1(&s->batch, &s->riter,
                                             sizeof(s->riter)) !=
                PRDB_SDK_BATCH_OK) {
                return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
            if (s->batch.finished || s->batch.continuation == NULL) {
                s->cursor_open = 0;
            } else {
                memcpy(s->cursor, s->batch.continuation, 16);
            }
            if (s->batch.row_count == 0) {
                if (!s->cursor_open) {
                    s->eof = 1;
                    break;
                }
                continue;
            }
        }
        uint32_t returned_cols = s->projection.count == 0
                                     ? s->col_count : s->projection.count;
        prdb_sdk_row_v1 row = {0};
        if (prdb_sdk_batch_row_next_v1(&s->riter, &row, sizeof(row)) !=
                PRDB_SDK_BATCH_OK ||
            row.cell_count != returned_cols) {
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        prdb_sdk_cell_iterator_v1 citer = {0};
        if (prdb_sdk_row_cells_begin_v1(&row, &citer, sizeof(citer)) !=
            PRDB_SDK_BATCH_OK) {
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        for (uint32_t c = 0; c < returned_cols; ++c) {
            uint32_t ordinal = s->projection.count == 0
                                   ? c : s->projection.ordinals[c];
            if (prdb_sdk_cell_next_v1(&citer, &s->cells[ordinal],
                                      sizeof(s->cells[ordinal])) !=
                PRDB_SDK_BATCH_OK) {
                return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
        }
        ++s->row_idx;
        if (s->row_idx >= s->batch.row_count && !s->cursor_open) {
            s->eof = 1;
        }
        *has_row_out = 1;
        return PRDB_SDK_SQL_DISPATCH_OK;
    }
    return PRDB_SDK_SQL_DISPATCH_OK;
}

static int32_t stream_base_relation(exec_ctx *ec,
                                    const prdb_sdk_executor_relation_v1 *rel,
                                    const scan_projection *projection,
                                    stream_row_consumer_fn consumer,
                                    void *consumer_ctx) {
    base_scan_stream s;
    int32_t st = base_scan_stream_open_projected(ec, rel, projection, &s);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) return st;
    uint8_t has_row = 0;
    uint8_t stop = 0;
    while (!stop) {
        st = base_scan_stream_next(&s, &has_row);
        if (st != PRDB_SDK_SQL_DISPATCH_OK || !has_row) break;
        st = consumer(consumer_ctx, s.cells, rel->column_count, &stop);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
    }
    base_scan_stream_close(&s);
    return st;
}

/* Return false when the bound expression may have dependencies we cannot
 * enumerate (including correlated subqueries). Keep the full row then. */
static int mark_scan_columns(const prdb_sql_expr *e, uint8_t *used,
                             uint32_t count) {
    if (e == NULL) return 1;
    switch (e->kind) {
        case PRDB_SQL_EXPR_NULL:
        case PRDB_SQL_EXPR_BOOL:
        case PRDB_SQL_EXPR_INT:
        case PRDB_SQL_EXPR_DECIMAL:
        case PRDB_SQL_EXPR_STRING:
        case PRDB_SQL_EXPR_DATE:
        case PRDB_SQL_EXPR_TIMESTAMP:
        case PRDB_SQL_EXPR_INTERVAL:
        case PRDB_SQL_EXPR_PARAMETER:
            return 1;
        case PRDB_SQL_EXPR_COLUMN:
            if (e->u.col.scope_depth != 0) return 1;
            if (!e->is_bound || e->u.col.col_ordinal >= count) return 0;
            used[e->u.col.col_ordinal] = 1;
            return 1;
        case PRDB_SQL_EXPR_UNARY:
            return mark_scan_columns(e->u.unary.operand, used, count);
        case PRDB_SQL_EXPR_BINARY:
            return mark_scan_columns(e->u.binary.left, used, count) &&
                   mark_scan_columns(e->u.binary.right, used, count);
        case PRDB_SQL_EXPR_BETWEEN:
            return mark_scan_columns(e->u.between.expr, used, count) &&
                   mark_scan_columns(e->u.between.low, used, count) &&
                   mark_scan_columns(e->u.between.high, used, count);
        case PRDB_SQL_EXPR_IN_LIST:
            if (!mark_scan_columns(e->u.in_list.expr, used, count)) return 0;
            for (uint32_t i = 0; i < e->u.in_list.item_count; ++i) {
                if (!mark_scan_columns(e->u.in_list.items[i], used, count)) return 0;
            }
            return 1;
        case PRDB_SQL_EXPR_CASE:
            if (!mark_scan_columns(e->u.case_expr.operand, used, count) ||
                !mark_scan_columns(e->u.case_expr.else_expr, used, count)) return 0;
            for (uint32_t i = 0; i < e->u.case_expr.branch_count; ++i) {
                if (!mark_scan_columns(e->u.case_expr.when_exprs[i], used, count) ||
                    !mark_scan_columns(e->u.case_expr.then_exprs[i], used, count)) return 0;
            }
            return 1;
        case PRDB_SQL_EXPR_EXTRACT:
            return mark_scan_columns(e->u.extract.arg, used, count);
        case PRDB_SQL_EXPR_SUBSTRING:
            return mark_scan_columns(e->u.substring.str, used, count) &&
                   mark_scan_columns(e->u.substring.start, used, count) &&
                   mark_scan_columns(e->u.substring.len, used, count);
        case PRDB_SQL_EXPR_COALESCE:
            for (uint32_t i = 0; i < e->u.coalesce.arg_count; ++i) {
                if (!mark_scan_columns(e->u.coalesce.args[i], used, count)) return 0;
            }
            return 1;
        case PRDB_SQL_EXPR_AGGREGATE:
            return mark_scan_columns(e->u.agg.arg, used, count);
        default:
            return 0;
    }
}

static scan_projection select_scan_projection(
    const prdb_sql_select_ast *sel, const prdb_sql_select_item *proj,
    uint32_t proj_count, uint32_t col_count, uint8_t (*ids)[16],
    uint16_t *ordinals) {
    scan_projection result = {0};
    uint8_t used[PRDB_SDK_SQL_MAX_RELATION_COLUMNS] = {0};
    if (ids == NULL ||
        !mark_scan_columns(sel->where_expr, used, col_count) ||
        !mark_scan_columns(sel->having_expr, used, col_count)) return result;
    for (uint32_t i = 0; i < proj_count; ++i) {
        if (!mark_scan_columns(proj[i].expr, used, col_count)) return result;
    }
    for (uint32_t i = 0; i < sel->group_by_count; ++i) {
        if (!mark_scan_columns(sel->group_by[i], used, col_count)) return result;
    }
    for (uint32_t i = 0; i < sel->order_by_count; ++i) {
        if (!mark_scan_columns(sel->order_by[i].expr, used, col_count)) return result;
    }

    uint16_t selected = 0;
    for (uint32_t c = 0; c < col_count; ++c) {
        if (used[c]) {
            ordinals[selected] = (uint16_t)c;
            if (selected != c) memcpy(ids[selected], ids[c], 16);
            ++selected;
        }
    }
    /* OPEN_SCAN count zero means the full shape, including for COUNT(*). */
    if (selected != 0 && selected < col_count) {
        result = (scan_projection){ids, ordinals, selected};
    }
    return result;
}

static int pack_spill_join_record(uint8_t side, const prdb_sdk_value_v1 *cells,
                                  uint32_t col_count, uint8_t *buf,
                                  uint32_t capacity) {
    if (capacity < 5) return 0;
    memset(buf, 0, capacity);
    buf[0] = side;
    memcpy(buf + 1, &col_count, 4);
    uint32_t off = 5;
    for (uint32_t c = 0; c < col_count; ++c) {
        if (off + 7 > capacity) return 0;
        buf[off++] = (uint8_t)cells[c].state;
        memcpy(buf + off, &cells[c].type_code, 4);
        off += 4;
        uint16_t dlen = 0;
        if (cells[c].state == PRDB_SDK_VALUE_STATE_VALUE &&
            cells[c].data_len > 0 && cells[c].data != NULL) {
            if (cells[c].data_len > UINT16_MAX) return 0;
            dlen = (uint16_t)cells[c].data_len;
        }
        memcpy(buf + off, &dlen, 2);
        off += 2;
        if (dlen > 0) {
            if (off + dlen > capacity) return 0;
            memcpy(buf + off, cells[c].data, dlen);
            off += dlen;
        }
    }
    return 1;
}

static int unpack_spill_join_record(const uint8_t *buf, uint32_t capacity,
                                    uint32_t expected_cols,
                                    prdb_sdk_value_v1 *cells_out) {
    if (capacity < 5) return 0;
    uint32_t col_count = 0;
    memcpy(&col_count, buf + 1, 4);
    if (col_count != expected_cols) return 0;
    uint32_t off = 5;
    for (uint32_t c = 0; c < col_count; ++c) {
        if (off + 7 > capacity) return 0;
        uint8_t state = buf[off++];
        uint32_t tc = 0;
        memcpy(&tc, buf + off, 4);
        off += 4;
        uint16_t dlen = 0;
        memcpy(&dlen, buf + off, 2);
        off += 2;
        if (off + dlen > capacity) return 0;
        cells_out[c] = (prdb_sdk_value_v1){
            sizeof(prdb_sdk_value_v1),
            PRDB_SDK_VALUE_ABI_V1_VERSION,
            state,
            tc,
            dlen > 0 ? (buf + off) : NULL,
            dlen};
        off += dlen;
    }
    return 1;
}

typedef struct spill_join_side_ctx {
    base_scan_stream stream;
    uint8_t side;
    int32_t error_status;
} spill_join_side_ctx;

typedef struct spill_join_exec_ctx {
    exec_ctx *ec;
    uint32_t left_cols;
    uint32_t right_cols;
    uint32_t total_cols;
    prdb_sdk_value_v1 *combined;
    prdb_sql_eval_scope *eval_scopes;
    uint32_t outer_scope_count;
    prdb_sql_expr *eq_left;
    prdb_sql_expr *eq_right;
    prdb_sql_expr *on_cond;
    subq_runtime *sub_rt;
    stream_row_consumer_fn consumer;
    void *consumer_ctx;
    int32_t error_status;
    uint8_t stop;
} spill_join_exec_ctx;

static int32_t spill_join_source_cb(void *vctx, uint8_t *record,
                                    uint32_t capacity,
                                    uint8_t *has_record_out) {
    spill_join_side_ctx *sc = (spill_join_side_ctx *)vctx;
    uint8_t has_row = 0;
    int32_t st = base_scan_stream_next(&sc->stream, &has_row);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) {
        sc->error_status = st;
        return -1;
    }
    if (!has_row) {
        *has_record_out = 0;
        return 0;
    }
    if (!pack_spill_join_record(sc->side, sc->stream.cells, sc->stream.col_count,
                                record, capacity)) {
        sc->error_status = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        return -1;
    }
    *has_record_out = 1;
    return 0;
}

static int32_t spill_join_hash_cb(void *vctx, const uint8_t *record,
                                  uint32_t record_bytes, uint64_t *hash_out) {
    spill_join_exec_ctx *jc = (spill_join_exec_ctx *)vctx;
    uint8_t side = record[0];
    prdb_sql_expr *key_expr = side == 0 ? jc->eq_left : jc->eq_right;
    uint32_t expected = side == 0 ? jc->left_cols : jc->right_cols;
    prdb_sdk_value_v1 *dst =
        side == 0 ? jc->combined : (jc->combined + jc->left_cols);
    if (!unpack_spill_join_record(record, record_bytes, expected, dst)) {
        jc->error_status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return -1;
    }
    prdb_sql_eval_row_set rctx = {
        jc->eval_scopes, 1 + jc->outer_scope_count, jc->ec->params,
        jc->ec->param_count, jc->ec->param_meta, NULL, 0, eval_subquery_cb,
        jc->sub_rt};
    prdb_sql_owned_val kv = {0};
    if (prdb_sql_eval_expr_v1(key_expr, &rctx, &kv) != PRDB_SDK_SQL_EVAL_OK) {
        prdb_sql_owned_val_free(&kv);
        jc->error_status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return -1;
    }
    *hash_out = kv.val.state == PRDB_SDK_VALUE_STATE_VALUE
                    ? hash_value(&kv.val, key_expr->bound_scale)
                    : 0;
    prdb_sql_owned_val_free(&kv);
    return 0;
}

static int32_t spill_join_equal_cb(void *vctx, const uint8_t *left,
                                   const uint8_t *right, uint32_t record_bytes,
                                   uint8_t *equal_out) {
    spill_join_exec_ctx *jc = (spill_join_exec_ctx *)vctx;
    if (!unpack_spill_join_record(left, record_bytes, jc->left_cols,
                                  jc->combined) ||
        !unpack_spill_join_record(right, record_bytes, jc->right_cols,
                                  jc->combined + jc->left_cols)) {
        jc->error_status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return -1;
    }
    prdb_sql_eval_row_set rctx = {
        jc->eval_scopes, 1 + jc->outer_scope_count, jc->ec->params,
        jc->ec->param_count, jc->ec->param_meta, NULL, 0, eval_subquery_cb,
        jc->sub_rt};
    prdb_sql_owned_val lk = {0}, rk = {0};
    if (prdb_sql_eval_expr_v1(jc->eq_left, &rctx, &lk) != PRDB_SDK_SQL_EVAL_OK ||
        prdb_sql_eval_expr_v1(jc->eq_right, &rctx, &rk) != PRDB_SDK_SQL_EVAL_OK) {
        prdb_sql_owned_val_free(&lk);
        prdb_sql_owned_val_free(&rk);
        jc->error_status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return -1;
    }
    uint8_t sc = jc->eq_left->bound_scale > jc->eq_right->bound_scale
                     ? jc->eq_left->bound_scale
                     : jc->eq_right->bound_scale;
    *equal_out =
        (lk.val.state == PRDB_SDK_VALUE_STATE_VALUE &&
         rk.val.state == PRDB_SDK_VALUE_STATE_VALUE &&
         values_equal_for_key(&lk.val, &rk.val, sc, 0))
            ? 1
            : 0;
    prdb_sql_owned_val_free(&lk);
    prdb_sql_owned_val_free(&rk);
    return 0;
}

static int32_t spill_join_output_cb(void *vctx, const uint8_t *left,
                                    const uint8_t *right,
                                    uint32_t record_bytes) {
    spill_join_exec_ctx *jc = (spill_join_exec_ctx *)vctx;
    if (jc->stop) return 0;
    if (!unpack_spill_join_record(left, record_bytes, jc->left_cols,
                                  jc->combined) ||
        !unpack_spill_join_record(right, record_bytes, jc->right_cols,
                                  jc->combined + jc->left_cols)) {
        jc->error_status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return -1;
    }
    if (jc->on_cond != NULL) {
        prdb_sql_eval_row_set rctx = {
            jc->eval_scopes, 1 + jc->outer_scope_count, jc->ec->params,
            jc->ec->param_count, jc->ec->param_meta, NULL, 0,
            eval_subquery_cb, jc->sub_rt};
        uint32_t truth = 0;
        if (prdb_sql_eval_truth_v1(jc->on_cond, &rctx, &truth) !=
            PRDB_SDK_SQL_EVAL_OK) {
            jc->error_status = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            return -1;
        }
        if (truth != PRDB_SDK_SQL_TRUTH_TRUE) return 0;
    }
    int32_t st = jc->consumer(jc->consumer_ctx, jc->combined, jc->total_cols,
                              &jc->stop);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) {
        jc->error_status = st;
        return -1;
    }
    return 0;
}

static int32_t spill_join_cancel_cb(void *vctx) {
    spill_join_exec_ctx *jc = (spill_join_exec_ctx *)vctx;
    if (jc->stop) return 1;
    int32_t cancelled = 0;
    if (prdb_sdk_executor_check_cancelled_v1(jc->ec->host, &cancelled) !=
        PRDB_SDK_EXECUTOR_OK) {
        return 1;
    }
    return cancelled != 0 ? 1 : 0;
}

typedef struct mem_join_probe_ctx {
    exec_ctx *ec;
    const mat_table *left_t;
    uint32_t right_cols;
    uint32_t total_cols;
    prdb_sdk_value_v1 *combined;
    prdb_sql_eval_scope *eval_scopes;
    uint32_t outer_scope_count;
    prdb_sql_expr *eq_left;
    prdb_sql_expr *eq_right;
    prdb_sql_expr *on_cond;
    subq_runtime *sub_rt;
    const uint32_t *buckets;
    const uint32_t *next_idx;
    const prdb_sql_owned_val *lkeys;
    uint32_t nbuckets;
    uint8_t cmp_scale;
    stream_row_consumer_fn consumer;
    void *consumer_ctx;
} mem_join_probe_ctx;

static int32_t mem_join_probe_row_cb(void *vctx, const prdb_sdk_value_v1 *cells,
                                     uint32_t col_count, uint8_t *stop_out) {
    mem_join_probe_ctx *mc = (mem_join_probe_ctx *)vctx;
    if (col_count != mc->right_cols) return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    if (mc->right_cols > 0) {
        memcpy(mc->combined + mc->left_t->col_count, cells,
               mc->right_cols * sizeof(prdb_sdk_value_v1));
    }
    prdb_sql_eval_row_set rctx = {
        mc->eval_scopes, 1 + mc->outer_scope_count, mc->ec->params,
        mc->ec->param_count, mc->ec->param_meta, NULL, 0, eval_subquery_cb,
        mc->sub_rt};
    prdb_sql_owned_val rk = {0};
    if (prdb_sql_eval_expr_v1(mc->eq_right, &rctx, &rk) !=
        PRDB_SDK_SQL_EVAL_OK) {
        prdb_sql_owned_val_free(&rk);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    int32_t st = PRDB_SDK_SQL_DISPATCH_OK;
    if (rk.val.state == PRDB_SDK_VALUE_STATE_VALUE) {
        uint64_t h = hash_value(&rk.val, mc->eq_right->bound_scale);
        uint32_t b = (uint32_t)(h & (mc->nbuckets - 1));
        for (uint32_t l = mc->buckets[b]; l != UINT32_MAX;
             l = mc->next_idx[l]) {
            if (!values_equal_for_key(&mc->lkeys[l].val, &rk.val,
                                      mc->cmp_scale, 0)) {
                continue;
            }
            if (mc->left_t->col_count > 0) {
                memcpy(mc->combined, mc->left_t->rows[l].cells,
                       mc->left_t->col_count * sizeof(prdb_sdk_value_v1));
            }
            if (mc->on_cond != NULL) {
                uint32_t truth = 0;
                if (prdb_sql_eval_truth_v1(mc->on_cond, &rctx, &truth) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                if (truth != PRDB_SDK_SQL_TRUTH_TRUE) continue;
            }
            st = mc->consumer(mc->consumer_ctx, mc->combined, mc->total_cols,
                              stop_out);
            if (st != PRDB_SDK_SQL_DISPATCH_OK || *stop_out) break;
        }
    }
    prdb_sql_owned_val_free(&rk);
    return st;
}

/* --- Streaming SELECT row consumer --- */

typedef struct stream_agg_acc {
    uint64_t count;
    int64_t int_sum;
    uint8_t dec_sum[16];
    prdb_sql_owned_val best;
    uint8_t has_best;
} stream_agg_acc;

typedef struct stream_group_entry {
    prdb_sql_owned_val *gkeys;
    prdb_sdk_value_v1 *rep_cells;
    stream_agg_acc *accs;
    uint64_t hash;
} stream_group_entry;

typedef struct stream_select_ctx {
    exec_ctx *ec;
    prdb_sql_select_ast *sel;
    const prdb_sdk_sql_column_shape_v1 *from_cols;
    uint32_t from_col_count;
    prdb_sql_eval_scope *eval_scopes;
    uint32_t outer_scope_count;
    subq_runtime *sub_rt;
    prdb_sql_select_item *proj;
    uint32_t proj_cnt;
    agg_collector *aggs;
    int is_grouped;
    mat_table *out_table;
    mat_table *pre_sort_t;
    sort_row_item **sort_items;
    uint32_t *sort_cap;
    uint64_t matched_cnt;
    prdb_sdk_value_v1 *pvals;
    prdb_sql_owned_val *povals;
    /* Streaming group hash table */
    stream_group_entry *groups;
    uint32_t g_cnt;
    uint32_t g_cap;
    uint32_t *ht;
    uint32_t *next_g;
    uint32_t nbuckets;
    prdb_sql_arena rep_arena;
} stream_select_ctx;

static int32_t stream_select_consume_row(void *vctx,
                                         const prdb_sdk_value_v1 *cells,
                                         uint32_t col_count,
                                         uint8_t *stop_out) {
    stream_select_ctx *sc = (stream_select_ctx *)vctx;
    prdb_sql_select_ast *sel = sc->sel;
    sc->eval_scopes[0] =
        (prdb_sql_eval_scope){sc->from_cols, cells, col_count};
    prdb_sql_eval_row_set rctx = {
        sc->eval_scopes, 1 + sc->outer_scope_count, sc->ec->params,
        sc->ec->param_count, sc->ec->param_meta, NULL, 0, eval_subquery_cb,
        sc->sub_rt};

    if (sel->where_expr != NULL) {
        uint32_t truth = 0;
        if (prdb_sql_eval_truth_v1(sel->where_expr, &rctx, &truth) !=
            PRDB_SDK_SQL_EVAL_OK) {
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        if (truth != PRDB_SDK_SQL_TRUTH_TRUE) return PRDB_SDK_SQL_DISPATCH_OK;
    }

    if (!sc->is_grouped) {
        if (!sel->distinct && sel->order_by_count == 0) {
            if (sel->has_offset && sc->matched_cnt < sel->offset) {
                ++sc->matched_cnt;
                return PRDB_SDK_SQL_DISPATCH_OK;
            }
            ++sc->matched_cnt;
            if (sel->has_limit && sc->out_table->row_count >= sel->limit) {
                *stop_out = 1;
                return PRDB_SDK_SQL_DISPATCH_OK;
            }
            for (uint32_t p = 0; p < sc->proj_cnt; ++p) {
                if (prdb_sql_eval_expr_v1(sc->proj[p].expr, &rctx,
                                          &sc->povals[p]) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    for (uint32_t k = 0; k <= p; ++k)
                        prdb_sql_owned_val_free(&sc->povals[k]);
                    return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                }
                sc->pvals[p] = sc->povals[p].val;
                if (sc->pvals[p].state == PRDB_SDK_VALUE_STATE_VALUE &&
                    sc->out_table->cols[p].type_code !=
                        sc->pvals[p].type_code) {
                    sc->out_table->cols[p].type_code = sc->pvals[p].type_code;
                }
            }
            int ok = mat_table_append_row(sc->out_table, sc->pvals, NULL);
            for (uint32_t p = 0; p < sc->proj_cnt; ++p)
                prdb_sql_owned_val_free(&sc->povals[p]);
            if (!ok) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            if (sel->has_limit && sc->out_table->row_count >= sel->limit) {
                *stop_out = 1;
            }
            return PRDB_SDK_SQL_DISPATCH_OK;
        }

        for (uint32_t p = 0; p < sc->proj_cnt; ++p) {
            if (prdb_sql_eval_expr_v1(sc->proj[p].expr, &rctx,
                                      &sc->povals[p]) != PRDB_SDK_SQL_EVAL_OK) {
                for (uint32_t k = 0; k <= p; ++k)
                    prdb_sql_owned_val_free(&sc->povals[k]);
                return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
            sc->pvals[p] = sc->povals[p].val;
            if (sc->pvals[p].state == PRDB_SDK_VALUE_STATE_VALUE &&
                sc->out_table->cols[p].type_code != sc->pvals[p].type_code) {
                sc->out_table->cols[p].type_code = sc->pvals[p].type_code;
            }
        }
        int ok = mat_table_append_row(sc->pre_sort_t, sc->pvals, NULL);
        for (uint32_t p = 0; p < sc->proj_cnt; ++p)
            prdb_sql_owned_val_free(&sc->povals[p]);
        if (!ok) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;

        if (sel->order_by_count > 0) {
            if (sc->pre_sort_t->row_count > *sc->sort_cap) {
                uint32_t ncap = *sc->sort_cap == 0 ? 64 : *sc->sort_cap * 2;
                sort_row_item *ns = (sort_row_item *)realloc(
                    *sc->sort_items, ncap * sizeof(sort_row_item));
                if (ns == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                *sc->sort_items = ns;
                *sc->sort_cap = ncap;
            }
            sort_row_item *si =
                &(*sc->sort_items)[sc->pre_sort_t->row_count - 1];
            si->row_idx = sc->pre_sort_t->row_count - 1;
            si->keys = (prdb_sql_owned_val *)calloc(
                sel->order_by_count, sizeof(prdb_sql_owned_val));
            if (si->keys == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            for (uint32_t k = 0; k < sel->order_by_count; ++k) {
                prdb_sql_eval_expr_v1(sel->order_by[k].expr, &rctx,
                                      &si->keys[k]);
            }
        }
        return PRDB_SDK_SQL_DISPATCH_OK;
    }

    /* Streaming GROUP BY / Aggregate update */
    uint32_t gb_cnt = sel->group_by_count;
    prdb_sql_owned_val *gkeys =
        gb_cnt == 0
            ? NULL
            : (prdb_sql_owned_val *)calloc(gb_cnt, sizeof(prdb_sql_owned_val));
    if (gb_cnt > 0 && gkeys == NULL)
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    uint64_t h = 0;
    for (uint32_t g = 0; g < gb_cnt; ++g) {
        if (prdb_sql_eval_expr_v1(sel->group_by[g], &rctx, &gkeys[g]) !=
            PRDB_SDK_SQL_EVAL_OK) {
            for (uint32_t k = 0; k <= g; ++k)
                prdb_sql_owned_val_free(&gkeys[k]);
            free(gkeys);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        h ^= hash_value(&gkeys[g].val, sel->group_by[g]->bound_scale) +
             0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    uint32_t b = (uint32_t)(h & (sc->nbuckets - 1));
    uint32_t found_g = UINT32_MAX;
    for (uint32_t g = sc->ht[b]; g != UINT32_MAX; g = sc->next_g[g]) {
        if (sc->groups[g].hash != h) continue;
        int eq = 1;
        for (uint32_t k = 0; k < gb_cnt; ++k) {
            if (!values_equal_for_key(&gkeys[k].val,
                                      &sc->groups[g].gkeys[k].val,
                                      sel->group_by[k]->bound_scale, 1)) {
                eq = 0;
                break;
            }
        }
        if (eq) {
            found_g = g;
            break;
        }
    }
    if (found_g != UINT32_MAX) {
        for (uint32_t k = 0; k < gb_cnt; ++k)
            prdb_sql_owned_val_free(&gkeys[k]);
        free(gkeys);
    } else {
        if (sc->g_cnt == sc->g_cap) {
            uint32_t ncap = sc->g_cap == 0 ? 16 : sc->g_cap * 2;
            stream_group_entry *ng = (stream_group_entry *)realloc(
                sc->groups, ncap * sizeof(stream_group_entry));
            uint32_t *nn =
                (uint32_t *)realloc(sc->next_g, ncap * sizeof(uint32_t));
            if (ng == NULL || nn == NULL) {
                free(ng ? ng : sc->groups);
                free(nn ? nn : sc->next_g);
                for (uint32_t k = 0; k < gb_cnt; ++k)
                    prdb_sql_owned_val_free(&gkeys[k]);
                free(gkeys);
                return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            }
            sc->groups = ng;
            sc->next_g = nn;
            sc->g_cap = ncap;
            if (sc->g_cnt * 2 >= sc->nbuckets) {
                uint32_t nnb = sc->nbuckets * 2;
                uint32_t *nht = (uint32_t *)realloc(sc->ht, nnb * sizeof(uint32_t));
                if (nht == NULL) {
                    for (uint32_t k = 0; k < gb_cnt; ++k)
                        prdb_sql_owned_val_free(&gkeys[k]);
                    free(gkeys);
                    return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                }
                sc->ht = nht;
                sc->nbuckets = nnb;
                memset(sc->ht, 0xff, sc->nbuckets * sizeof(uint32_t));
                for (uint32_t k = 0; k < sc->g_cnt; ++k) {
                    uint32_t kb =
                        (uint32_t)(sc->groups[k].hash & (sc->nbuckets - 1));
                    sc->next_g[k] = sc->ht[kb];
                    sc->ht[kb] = k;
                }
                b = (uint32_t)(h & (sc->nbuckets - 1));
            }
        }
        found_g = sc->g_cnt++;
        stream_group_entry *ge = &sc->groups[found_g];
        memset(ge, 0, sizeof(*ge));
        ge->gkeys = gkeys;
        ge->hash = h;
        ge->accs = (stream_agg_acc *)calloc(
            sc->aggs->count == 0 ? 1 : sc->aggs->count,
            sizeof(stream_agg_acc));
        if (col_count > 0) {
            ge->rep_cells = (prdb_sdk_value_v1 *)prdb_sql_arena_alloc(
                &sc->rep_arena, col_count * sizeof(prdb_sdk_value_v1), 8);
            if (ge->rep_cells != NULL) {
                for (uint32_t c = 0; c < col_count; ++c) {
                    ge->rep_cells[c] = cells[c];
                    if (cells[c].state == PRDB_SDK_VALUE_STATE_VALUE &&
                        cells[c].data_len > 0 && cells[c].data != NULL) {
                        uint8_t *db = (uint8_t *)prdb_sql_arena_alloc(
                            &sc->rep_arena, (size_t)cells[c].data_len, 1);
                        if (db != NULL) {
                            memcpy(db, cells[c].data, (size_t)cells[c].data_len);
                            ge->rep_cells[c].data = db;
                        }
                    }
                }
            }
        }
        sc->next_g[found_g] = sc->ht[b];
        sc->ht[b] = found_g;
    }

    stream_group_entry *ge = &sc->groups[found_g];
    for (uint32_t a = 0; a < sc->aggs->count; ++a) {
        prdb_sql_expr *ae = sc->aggs->aggs[a];
        uint32_t ak = ae->u.agg.agg_kind;
        stream_agg_acc *acc = &ge->accs[a];
        if (ak == PRDB_SDK_SQL_AGGREGATE_COUNT_STAR) {
            ++acc->count;
            continue;
        }
        prdb_sql_owned_val v = {0};
        if (prdb_sql_eval_expr_v1(ae->u.agg.arg, &rctx, &v) !=
            PRDB_SDK_SQL_EVAL_OK) {
            prdb_sql_owned_val_free(&v);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        if (v.val.state == PRDB_SDK_VALUE_STATE_NULL) {
            prdb_sql_owned_val_free(&v);
            continue;
        }
        ++acc->count;
        if (ak == PRDB_SDK_SQL_AGGREGATE_COUNT_COLUMN) {
            prdb_sql_owned_val_free(&v);
        } else if (ak == PRDB_SDK_SQL_AGGREGATE_MIN ||
                   ak == PRDB_SDK_SQL_AGGREGATE_MAX) {
            if (!acc->has_best) {
                acc->best = v;
                if (acc->best.val.data == v.inline_buf)
                    acc->best.val.data = acc->best.inline_buf;
                acc->has_best = 1;
            } else {
                uint8_t asc = ae->u.agg.arg->bound_scale;
                uint32_t cmp_op = ak == PRDB_SDK_SQL_AGGREGATE_MIN
                                      ? PRDB_SDK_SQL_COMPARE_LESS
                                      : PRDB_SDK_SQL_COMPARE_GREATER;
                uint32_t tr = 0;
                prdb_sdk_sql_compare_v1(&v.val, &acc->best.val, cmp_op, asc,
                                        asc, &tr);
                if (tr == PRDB_SDK_SQL_TRUTH_TRUE) {
                    prdb_sql_owned_val_free(&acc->best);
                    acc->best = v;
                    if (acc->best.val.data == v.inline_buf)
                        acc->best.val.data = acc->best.inline_buf;
                } else {
                    prdb_sql_owned_val_free(&v);
                }
            }
        } else {
            uint32_t at = ae->u.agg.arg->bound_type;
            if (at != PRDB_SDK_VALUE_TYPE_DECIMAL) {
                int64_t iv = 0;
                if (v.val.type_code == PRDB_SDK_VALUE_TYPE_SMALLINT) {
                    int16_t x = 0;
                    prdb_sdk_value_get_smallint_v1(&v.val, &x);
                    iv = x;
                } else if (v.val.type_code == PRDB_SDK_VALUE_TYPE_INTEGER) {
                    int32_t x = 0;
                    prdb_sdk_value_get_integer_v1(&v.val, &x);
                    iv = x;
                } else {
                    prdb_sdk_value_get_bigint_v1(&v.val, &iv);
                }
                acc->int_sum += iv;
            } else {
                be128_add(acc->dec_sum, v.val.data);
            }
            prdb_sql_owned_val_free(&v);
        }
    }
    return PRDB_SDK_SQL_DISPATCH_OK;
}

/* --- Optimizer lowering, index fast-paths & EXPLAIN profiler --- */

static int32_t prof_emit_line(exec_ctx *ec, const char *line) {
    static const uint8_t col_name[] = "query_plan";
    prdb_sdk_sql_column_shape_v1 col = {0};
    col.ordinal = 0;
    col.type_code = PRDB_SDK_VALUE_TYPE_TEXT;
    col.name = col_name;
    col.name_len = (uint32_t)(sizeof(col_name) - 1);
    prdb_sdk_value_v1 val = {0};
    val.struct_size = sizeof(val);
    val.abi_version = PRDB_SDK_VALUE_ABI_V1_VERSION;
    val.state = PRDB_SDK_VALUE_STATE_VALUE;
    val.type_code = PRDB_SDK_VALUE_TYPE_TEXT;
    val.data = (const uint8_t *)line;
    val.data_len = (uint64_t)strlen(line);
    uint32_t ord = 0;
    uint64_t olen = 0;
    if (prdb_sdk_sql_write_projected_result_v1(
            ec->host, &col, 1, &ord, &val, 1, ec->result_buf,
            PRDB_SDK_SQL_RESULT_MAX_BYTES, &olen) != PRDB_SDK_SQL_RESULT_OK) {
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    return PRDB_SDK_SQL_DISPATCH_OK;
}

static int32_t prof_emit_result(exec_ctx *ec, const sql_profiler *p) {
    char line[512];
    for (uint32_t i = 0; i < p->node_count; ++i) {
        const sql_profile_node *n = &p->nodes[i];
        size_t pos = 0;
        uint32_t indent = n->depth > 16 ? 16 : n->depth;
        if (indent > 0) {
            for (uint32_t s = 0; s < (indent - 1) * 2 && pos + 4 < sizeof(line); ++s)
                line[pos++] = ' ';
            pos += (size_t)snprintf(line + pos, sizeof(line) - pos, "-> ");
        }
        if (n->detail[0] != '\0') {
            pos += (size_t)snprintf(line + pos, sizeof(line) - pos, "%s %s",
                                    n->op_name, n->detail);
        } else {
            pos += (size_t)snprintf(line + pos, sizeof(line) - pos, "%s",
                                    n->op_name);
        }
        if (n->has_est) {
            pos += (size_t)snprintf(line + pos, sizeof(line) - pos,
                                    " (cost=%.1f rows=%.0f)",
                                    n->est_cost, n->est_rows);
        }
        if (p->analyze) {
            double ms = (double)n->elapsed_ns / 1000000.0;
            pos += (size_t)snprintf(line + pos, sizeof(line) - pos,
                                    " (actual time=%.3fms rows=%llu",
                                    ms, (unsigned long long)n->actual_rows);
            if (n->ipc_calls > 0) {
                pos += (size_t)snprintf(line + pos, sizeof(line) - pos,
                                        " ipc=%llu",
                                        (unsigned long long)n->ipc_calls);
            }
            if (n->batches > 0) {
                pos += (size_t)snprintf(line + pos, sizeof(line) - pos,
                                        " batches=%llu",
                                        (unsigned long long)n->batches);
            }
            if (n->scan_cols > 0) {
                pos += (size_t)snprintf(line + pos, sizeof(line) - pos,
                                        " scan_cols=%u batch_bytes=%llu",
                                        n->scan_cols,
                                        (unsigned long long)n->batch_bytes);
            }
            if (n->spilled_bytes > 0) {
                pos += (size_t)snprintf(line + pos, sizeof(line) - pos,
                                        " spill_bytes=%llu",
                                        (unsigned long long)n->spilled_bytes);
            }
            snprintf(line + pos, sizeof(line) - pos, ")");
        }
        int32_t st = prof_emit_line(ec, line);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) return st;
    }
    snprintf(line, sizeof(line), "Planning Time: %.3f ms",
             (double)p->plan_ns / 1000000.0);
    int32_t st = prof_emit_line(ec, line);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) return st;
    if (p->analyze) {
        snprintf(line, sizeof(line), "Execution Time: %.3f ms",
                 (double)p->exec_ns / 1000000.0);
        st = prof_emit_line(ec, line);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) return st;
    }
    return PRDB_SDK_SQL_DISPATCH_OK;
}

typedef struct opt_lower_ctx {
    const table_slice *slices;
    uint32_t slice_cnt;
    const prdb_sdk_sql_column_shape_v1 *cols;
    uint32_t col_count;
    prdb_sdk_optimizer_expr_node_v1 *enodes;
    uint32_t enode_cnt;
    uint32_t enode_cap;
} opt_lower_ctx;

static int resolve_col_rel_idx(const opt_lower_ctx *lc, uint32_t col_ord,
                               uint16_t *rel_idx_out, const uint8_t **name_out,
                               uint32_t *name_len_out) {
    if (col_ord >= lc->col_count) return 0;
    for (uint32_t s = 0; s < lc->slice_cnt; ++s) {
        if (col_ord >= lc->slices[s].col_offset &&
            col_ord < lc->slices[s].col_offset + lc->slices[s].col_count) {
            *rel_idx_out = (uint16_t)s;
            *name_out = lc->cols[col_ord].name;
            *name_len_out = lc->cols[col_ord].name_len;
            return 1;
        }
    }
    return 0;
}

static int lower_expr_to_opt(const prdb_sql_expr *e, opt_lower_ctx *lc,
                             uint16_t *idx_out) {
    if (e == NULL || lc->enode_cnt >= lc->enode_cap) return 0;
    uint16_t idx = (uint16_t)lc->enode_cnt++;
    prdb_sdk_optimizer_expr_node_v1 *n = &lc->enodes[idx];
    memset(n, 0, sizeof(*n));
    switch (e->kind) {
    case PRDB_SQL_EXPR_NULL:
        n->tag = 0x00;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_BOOL:
        n->tag = 0x01;
        n->op = e->u.bool_val ? 1 : 0;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_INT:
        n->tag = 0x02;
        n->int_val = e->u.int_val;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_STRING:
        if (e->u.str_val.len > 4096) return 0;
        n->tag = 0x03;
        n->bytes = e->u.str_val.data;
        n->bytes_len = e->u.str_val.len;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_DECIMAL:
        n->tag = 0x08;
        n->bytes = e->u.dec_val.bytes;
        n->bytes_len = 16;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_DATE:
        n->tag = 0x04;
        n->int_val = e->u.date_days;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_TIMESTAMP:
        n->tag = 0x06;
        n->int_val = e->u.ts_micros;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_PARAMETER:
        if (e->u.param_index == 0 || e->u.param_index > 256) return 0;
        n->tag = 0x11;
        n->param_index = e->u.param_index;
        *idx_out = idx;
        return 1;
    case PRDB_SQL_EXPR_COLUMN: {
        if (e->u.col.scope_depth != 0) return 0;
        uint16_t ri = 0;
        const uint8_t *cn = NULL;
        uint32_t cl = 0;
        if (!resolve_col_rel_idx(lc, e->u.col.col_ordinal, &ri, &cn, &cl))
            return 0;
        n->tag = 0x10;
        n->relation_index = ri;
        n->bytes = cn;
        n->bytes_len = cl;
        *idx_out = idx;
        return 1;
    }
    case PRDB_SQL_EXPR_UNARY: {
        uint16_t child = 0;
        if (!lower_expr_to_opt(e->u.unary.operand, lc, &child)) return 0;
        n = &lc->enodes[idx];
        if (e->u.unary.op == PRDB_SQL_UOP_NOT) n->tag = 0x32;
        else if (e->u.unary.op == PRDB_SQL_UOP_IS_NULL) n->tag = 0x40;
        else if (e->u.unary.op == PRDB_SQL_UOP_IS_NOT_NULL) n->tag = 0x41;
        else return 0;
        n->children[0] = child;
        n->child_count = 1;
        *idx_out = idx;
        return 1;
    }
    case PRDB_SQL_EXPR_BINARY: {
        uint16_t l = 0, r = 0;
        if (!lower_expr_to_opt(e->u.binary.left, lc, &l) ||
            !lower_expr_to_opt(e->u.binary.right, lc, &r)) {
            return 0;
        }
        n = &lc->enodes[idx];
        if (e->u.binary.op == PRDB_SQL_BOP_AND) {
            n->tag = 0x30;
            n->children[0] = l;
            n->children[1] = r;
            n->child_count = 2;
        } else if (e->u.binary.op == PRDB_SQL_BOP_OR) {
            n->tag = 0x31;
            n->children[0] = l;
            n->children[1] = r;
            n->child_count = 2;
        } else {
            uint8_t cmp = 0xff;
            switch (e->u.binary.op) {
            case PRDB_SQL_BOP_EQ: cmp = 0; break;
            case PRDB_SQL_BOP_NE: cmp = 1; break;
            case PRDB_SQL_BOP_LT: cmp = 2; break;
            case PRDB_SQL_BOP_LE: cmp = 3; break;
            case PRDB_SQL_BOP_GT: cmp = 4; break;
            case PRDB_SQL_BOP_GE: cmp = 5; break;
            default: return 0;
            }
            n->tag = 0x20;
            n->op = cmp;
            n->children[0] = l;
            n->children[1] = r;
            n->child_count = 2;
        }
        *idx_out = idx;
        return 1;
    }
    case PRDB_SQL_EXPR_IN_LIST: {
        if (e->u.in_list.item_count == 0 || e->u.in_list.item_count > 16)
            return 0;
        uint16_t target = 0;
        if (!lower_expr_to_opt(e->u.in_list.expr, lc, &target)) return 0;
        uint16_t items[16];
        for (uint32_t i = 0; i < e->u.in_list.item_count; ++i) {
            if (!lower_expr_to_opt(e->u.in_list.items[i], lc, &items[i]))
                return 0;
        }
        n = &lc->enodes[idx];
        n->tag = 0x42;
        n->op = e->u.in_list.negated ? 1 : 0;
        n->in_target = target;
        n->child_count = (uint8_t)e->u.in_list.item_count;
        for (uint32_t i = 0; i < e->u.in_list.item_count; ++i)
            n->children[i] = items[i];
        *idx_out = idx;
        return 1;
    }
    default:
        return 0;
    }
}

static int decode_plan_scalar_value(const uint8_t *bytes, uint32_t len,
                                    uint32_t target_type, const exec_ctx *ec,
                                    prdb_sdk_value_v1 *out,
                                    uint8_t inline_buf[16]) {
    if (bytes == NULL || len == 0 || out == NULL) return 0;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->abi_version = PRDB_SDK_VALUE_ABI_V1_VERSION;
    uint8_t tag = bytes[0];
    if (tag == 0x00) {
        out->state = PRDB_SDK_VALUE_STATE_NULL;
        return 1;
    }
    if (tag == 0x01 && len >= 2) {
        inline_buf[0] = bytes[1] ? 1 : 0;
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        out->type_code = PRDB_SDK_VALUE_TYPE_BOOLEAN;
        out->data = inline_buf;
        out->data_len = 1;
        return 1;
    }
    if (tag == 0x02 && len >= 9) {
        uint64_t u = 0;
        for (int i = 0; i < 8; ++i) u = (u << 8) | bytes[1 + i];
        int64_t v = (int64_t)u;
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        if (target_type == PRDB_SDK_VALUE_TYPE_SMALLINT &&
            v >= INT16_MIN && v <= INT16_MAX) {
            uint16_t s = (uint16_t)(int16_t)v;
            inline_buf[0] = (uint8_t)(s >> 8);
            inline_buf[1] = (uint8_t)s;
            out->type_code = PRDB_SDK_VALUE_TYPE_SMALLINT;
            out->data = inline_buf;
            out->data_len = 2;
        } else if (target_type == PRDB_SDK_VALUE_TYPE_INTEGER &&
                   v >= INT32_MIN && v <= INT32_MAX) {
            uint32_t w = (uint32_t)(int32_t)v;
            inline_buf[0] = (uint8_t)(w >> 24);
            inline_buf[1] = (uint8_t)(w >> 16);
            inline_buf[2] = (uint8_t)(w >> 8);
            inline_buf[3] = (uint8_t)w;
            out->type_code = PRDB_SDK_VALUE_TYPE_INTEGER;
            out->data = inline_buf;
            out->data_len = 4;
        } else {
            memcpy(inline_buf, bytes + 1, 8);
            out->type_code = PRDB_SDK_VALUE_TYPE_BIGINT;
            out->data = inline_buf;
            out->data_len = 8;
        }
        return 1;
    }
    if ((tag == 0x03 || tag == 0x07) && len >= 3) {
        uint16_t slen = (uint16_t)(((uint16_t)bytes[1] << 8) | bytes[2]);
        if (3u + slen > len) return 0;
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        out->type_code = (tag == 0x07) ? PRDB_SDK_VALUE_TYPE_BYTEA
                                       : (target_type == PRDB_SDK_VALUE_TYPE_VARCHAR
                                              ? PRDB_SDK_VALUE_TYPE_VARCHAR
                                              : PRDB_SDK_VALUE_TYPE_TEXT);
        out->data = slen > 0 ? (bytes + 3) : NULL;
        out->data_len = slen;
        return 1;
    }
    if (tag == 0x04 && len >= 5) {
        memcpy(inline_buf, bytes + 1, 4);
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        out->type_code = PRDB_SDK_VALUE_TYPE_DATE;
        out->data = inline_buf;
        out->data_len = 4;
        return 1;
    }
    if (tag == 0x05 && len >= 17) {
        memcpy(inline_buf, bytes + 1, 16);
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        out->type_code = PRDB_SDK_VALUE_TYPE_DECIMAL;
        out->data = inline_buf;
        out->data_len = 16;
        return 1;
    }
    if (tag == 0x06 && len >= 9) {
        memcpy(inline_buf, bytes + 1, 8);
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        out->type_code = PRDB_SDK_VALUE_TYPE_TIMESTAMPTZ;
        out->data = inline_buf;
        out->data_len = 8;
        return 1;
    }
    if (tag == 0x08 && len >= 17) {
        memcpy(inline_buf, bytes + 1, 16);
        out->state = PRDB_SDK_VALUE_STATE_VALUE;
        out->type_code = PRDB_SDK_VALUE_TYPE_UUID;
        out->data = inline_buf;
        out->data_len = 16;
        return 1;
    }
    if (tag == 0x11 && len >= 5) {
        uint32_t pidx = ((uint32_t)bytes[1] << 24) | ((uint32_t)bytes[2] << 16) |
                        ((uint32_t)bytes[3] << 8) | bytes[4];
        if (pidx == 0 || pidx > ec->param_count) return 0;
        *out = ec->params[pidx - 1];
        return 1;
    }
    return 0;
}

static int submit_logical_plan_to_optimizer(
    exec_ctx *ec, const uint8_t *sc, uint32_t sc_len,
    const prdb_sdk_optimizer_logical_node_v1 *lnodes, uint32_t lcnt,
    uint16_t root_idx, prdb_sdk_optimizer_unified_plan_v1 *plan_out,
    uint8_t *opt_resp_buf, uint64_t opt_resp_cap) {
    uint64_t req_len = 0;
    if (prdb_sdk_optimizer_encode_unified_request_v1(
            sc, sc_len, lnodes, lcnt, root_idx, ec->req_buf,
            PRDB_SDK_OPTIMIZER_MAX_REQUEST_BYTES, &req_len) !=
        PRDB_SDK_OPTIMIZER_PLAN_OK) {
        return 0;
    }
    uint64_t resp_len = 0;
    prdb_sdk_optimizer_response_v1 resp = {0};
    if (prdb_sdk_optimizer_submit_unified_v1(
            ec->host, PRDB_IPC_OP_OPTIMIZE_SELECT, ec->req_buf, req_len,
            opt_resp_buf, opt_resp_cap, &resp_len, &resp, sizeof(resp)) !=
        PRDB_SDK_OPTIMIZER_PLAN_OK) {
        return 0;
    }
    if (resp.status != PRDB_SDK_OPTIMIZER_STATUS_SUCCESS ||
        resp.plan == NULL || resp.plan_len == 0) {
        return 0;
    }
    return prdb_sdk_optimizer_decode_unified_plan_v1(
               resp.plan, resp.plan_len, plan_out, sizeof(*plan_out)) ==
           PRDB_SDK_OPTIMIZER_PLAN_OK;
}

static int try_optimize_dml_filter(
    exec_ctx *ec, const uint8_t *sc, uint32_t sc_len, const uint8_t *rel_name,
    uint32_t rel_len, const prdb_sdk_sql_column_shape_v1 *cols,
    uint32_t col_count, const prdb_sql_expr *where_expr,
    prdb_sdk_optimizer_unified_plan_v1 *plan_out, uint8_t *opt_resp_buf,
    uint64_t opt_resp_cap) {
    if (ec->host->optimizer_request == NULL || where_expr == NULL) return 0;
    table_slice ts = {rel_name, rel_len, NULL, 0, 0, col_count};
    prdb_sdk_optimizer_expr_node_v1 enodes[PRDB_SDK_OPTIMIZER_MAX_EXPR_NODES];
    opt_lower_ctx lc = {&ts, 1, cols, col_count, enodes, 0,
                        PRDB_SDK_OPTIMIZER_MAX_EXPR_NODES};
    uint16_t eroot = 0;
    if (!lower_expr_to_opt(where_expr, &lc, &eroot)) return 0;

    prdb_sdk_optimizer_logical_node_v1 lnodes[2];
    memset(lnodes, 0, sizeof(lnodes));
    lnodes[0].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_SCAN;
    lnodes[0].relation_index = 0;
    lnodes[0].relation_name = rel_name;
    lnodes[0].relation_name_len = rel_len;
    lnodes[1].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_FILTER;
    lnodes[1].left_child = 0;
    lnodes[1].expr_nodes = enodes;
    lnodes[1].expr_node_count = lc.enode_cnt;
    lnodes[1].expr_root = eroot;

    return submit_logical_plan_to_optimizer(ec, sc, sc_len, lnodes, 2, 1,
                                            plan_out, opt_resp_buf,
                                            opt_resp_cap);
}

static int try_optimize_select(
    exec_ctx *ec, const prdb_sql_select_ast *sel,
    const table_slice *slices, uint32_t slice_cnt,
    const prdb_sdk_sql_column_shape_v1 *cols, uint32_t col_count,
    const prdb_sql_expr *join_eq_left, const prdb_sql_expr *join_eq_right,
    int is_stream_join, const agg_collector *aggs, int is_grouped,
    prdb_sdk_optimizer_unified_plan_v1 *plan_out, uint8_t *opt_resp_buf,
    uint64_t opt_resp_cap) {
    if (ec->host->optimizer_request == NULL || sel->from == NULL ||
        sel->cte_count > 0) {
        return 0;
    }
    const uint8_t *sc = ec->schema;
    uint32_t sc_len = ec->schema_len;
    if (!is_stream_join) {
        if (sel->from->kind != PRDB_SQL_TREF_BASE) return 0;
        if (sel->from->u.base.schema != NULL) {
            sc = sel->from->u.base.schema;
            sc_len = sel->from->u.base.schema_len;
        }
    }

    prdb_sdk_optimizer_logical_node_v1 lnodes[16];
    memset(lnodes, 0, sizeof(lnodes));
    uint32_t lcnt = 0;
    uint16_t cur = 0;

    prdb_sdk_optimizer_expr_node_v1 enodes[PRDB_SDK_OPTIMIZER_MAX_EXPR_NODES];
    opt_lower_ctx lc = {slices, slice_cnt, cols, col_count, enodes, 0,
                        PRDB_SDK_OPTIMIZER_MAX_EXPR_NODES};
    prdb_sdk_optimizer_col_ref_v1 j_lkey = {0}, j_rkey = {0};
    prdb_sdk_optimizer_col_ref_v1 gkeys[8];
    prdb_sdk_optimizer_agg_item_v1 aspecs[8];
    prdb_sdk_optimizer_order_item_v1 oitems[8];
    prdb_sdk_optimizer_col_ref_v1 pcols[PRDB_SDK_OPTIMIZER_PLAN_MAX_PROJECTIONS];

    if (!is_stream_join) {
        lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_SCAN;
        lnodes[lcnt].relation_index = 0;
        lnodes[lcnt].relation_name = sel->from->u.base.name;
        lnodes[lcnt].relation_name_len = sel->from->u.base.name_len;
        cur = (uint16_t)lcnt++;
    } else {
        const prdb_sql_table_ref *lr = sel->from->u.join.left;
        const prdb_sql_table_ref *rr = sel->from->u.join.right;
        if (join_eq_left == NULL || join_eq_right == NULL ||
            join_eq_left->kind != PRDB_SQL_EXPR_COLUMN ||
            join_eq_right->kind != PRDB_SQL_EXPR_COLUMN) {
            return 0;
        }
        if (!resolve_col_rel_idx(&lc, join_eq_left->u.col.col_ordinal,
                                 &j_lkey.relation_index, &j_lkey.column_name,
                                 &j_lkey.column_name_len) ||
            !resolve_col_rel_idx(&lc, join_eq_right->u.col.col_ordinal,
                                 &j_rkey.relation_index, &j_rkey.column_name,
                                 &j_rkey.column_name_len)) {
            return 0;
        }
        lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_SCAN;
        lnodes[lcnt].relation_index = 0;
        lnodes[lcnt].relation_name = lr->u.base.name;
        lnodes[lcnt].relation_name_len = lr->u.base.name_len;
        uint16_t li = (uint16_t)lcnt++;

        lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_SCAN;
        lnodes[lcnt].relation_index = 1;
        lnodes[lcnt].relation_name = rr->u.base.name;
        lnodes[lcnt].relation_name_len = rr->u.base.name_len;
        uint16_t ri = (uint16_t)lcnt++;

        lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_JOIN;
        lnodes[lcnt].join_type = 0; /* Inner */
        lnodes[lcnt].left_child = li;
        lnodes[lcnt].right_child = ri;
        lnodes[lcnt].columns = &j_lkey;
        lnodes[lcnt].right_keys = &j_rkey;
        lnodes[lcnt].column_count = 1;
        cur = (uint16_t)lcnt++;
    }

    if (sel->where_expr != NULL) {
        uint16_t eroot = 0;
        if (lower_expr_to_opt(sel->where_expr, &lc, &eroot)) {
            lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_FILTER;
            lnodes[lcnt].left_child = cur;
            lnodes[lcnt].expr_nodes = enodes;
            lnodes[lcnt].expr_node_count = lc.enode_cnt;
            lnodes[lcnt].expr_root = eroot;
            cur = (uint16_t)lcnt++;
        }
    }

    if (is_grouped) {
        if (sel->group_by_count <= 8 && aggs->count <= 8 &&
            (sel->group_by_count > 0 || aggs->count > 0)) {
            int ok = 1;
            for (uint32_t g = 0; g < sel->group_by_count; ++g) {
                if (sel->group_by[g]->kind != PRDB_SQL_EXPR_COLUMN ||
                    !resolve_col_rel_idx(
                        &lc, sel->group_by[g]->u.col.col_ordinal,
                        &gkeys[g].relation_index, &gkeys[g].column_name,
                        &gkeys[g].column_name_len)) {
                    ok = 0;
                    break;
                }
            }
            for (uint32_t a = 0; ok && a < aggs->count; ++a) {
                const prdb_sql_expr *ae = aggs->aggs[a];
                memset(&aspecs[a], 0, sizeof(aspecs[a]));
                switch (ae->u.agg.agg_kind) {
                case PRDB_SDK_SQL_AGGREGATE_COUNT_STAR:
                    aspecs[a].kind = 1;
                    aspecs[a].has_arg = 0;
                    break;
                case PRDB_SDK_SQL_AGGREGATE_MIN:
                    aspecs[a].kind = 2;
                    aspecs[a].has_arg = 1;
                    break;
                case PRDB_SDK_SQL_AGGREGATE_MAX:
                    aspecs[a].kind = 3;
                    aspecs[a].has_arg = 1;
                    break;
                case PRDB_SDK_SQL_AGGREGATE_SUM:
                    aspecs[a].kind = 4;
                    aspecs[a].has_arg = 1;
                    break;
                case PRDB_SDK_SQL_AGGREGATE_AVG:
                    aspecs[a].kind = 5;
                    aspecs[a].has_arg = 1;
                    break;
                case PRDB_SDK_SQL_AGGREGATE_COUNT_COLUMN:
                    aspecs[a].kind = 6;
                    aspecs[a].has_arg = 1;
                    break;
                default:
                    ok = 0;
                    break;
                }
                if (ok && aspecs[a].has_arg) {
                    if (ae->u.agg.arg == NULL ||
                        ae->u.agg.arg->kind != PRDB_SQL_EXPR_COLUMN ||
                        !resolve_col_rel_idx(
                            &lc, ae->u.agg.arg->u.col.col_ordinal,
                            &aspecs[a].arg.relation_index,
                            &aspecs[a].arg.column_name,
                            &aspecs[a].arg.column_name_len)) {
                        ok = 0;
                    }
                }
            }
            if (ok) {
                lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_AGGREGATE;
                lnodes[lcnt].left_child = cur;
                lnodes[lcnt].columns = sel->group_by_count > 0 ? gkeys : NULL;
                lnodes[lcnt].column_count = sel->group_by_count;
                lnodes[lcnt].aggs = aggs->count > 0 ? aspecs : NULL;
                lnodes[lcnt].agg_count = aggs->count;
                cur = (uint16_t)lcnt++;
            }
        }
    } else if (sel->item_count > 0 &&
               sel->item_count <= PRDB_SDK_OPTIMIZER_PLAN_MAX_PROJECTIONS) {
        uint32_t pcnt = 0;
        int all_cols = 1;
        for (uint32_t i = 0; i < sel->item_count; ++i) {
            if (sel->items[i].is_star ||
                sel->items[i].expr->kind != PRDB_SQL_EXPR_COLUMN) {
                all_cols = 0;
                break;
            }
            if (!resolve_col_rel_idx(
                    &lc, sel->items[i].expr->u.col.col_ordinal,
                    &pcols[pcnt].relation_index, &pcols[pcnt].column_name,
                    &pcols[pcnt].column_name_len)) {
                all_cols = 0;
                break;
            }
            ++pcnt;
        }
        if (all_cols && pcnt > 0) {
            lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_PROJECT;
            lnodes[lcnt].left_child = cur;
            lnodes[lcnt].columns = pcols;
            lnodes[lcnt].column_count = pcnt;
            cur = (uint16_t)lcnt++;
        }
    }

    if (sel->order_by_count > 0 && sel->order_by_count <= 8) {
        int ok = 1;
        for (uint32_t i = 0; i < sel->order_by_count; ++i) {
            memset(&oitems[i], 0, sizeof(oitems[i]));
            if (sel->order_by[i].expr->kind != PRDB_SQL_EXPR_COLUMN ||
                !resolve_col_rel_idx(
                    &lc, sel->order_by[i].expr->u.col.col_ordinal,
                    &oitems[i].column.relation_index,
                    &oitems[i].column.column_name,
                    &oitems[i].column.column_name_len)) {
                ok = 0;
                break;
            }
            oitems[i].is_agg_index = 0;
            oitems[i].descending = sel->order_by[i].descending ? 1 : 0;
            oitems[i].nulls_first = sel->order_by[i].nulls_first ? 1 : 0;
        }
        if (ok) {
            lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_SORT;
            lnodes[lcnt].left_child = cur;
            lnodes[lcnt].order_items = oitems;
            lnodes[lcnt].order_item_count = sel->order_by_count;
            cur = (uint16_t)lcnt++;
        }
    }

    if (sel->has_limit && sel->offset == 0 && sel->limit <= UINT32_MAX) {
        lnodes[lcnt].op_tag = PRDB_OPTIMIZER_LOGICAL_OP_LIMIT;
        lnodes[lcnt].left_child = cur;
        lnodes[lcnt].limit_count = (uint32_t)sel->limit;
        cur = (uint16_t)lcnt++;
    }

    return submit_logical_plan_to_optimizer(ec, sc, sc_len, lnodes, lcnt, cur,
                                            plan_out, opt_resp_buf,
                                            opt_resp_cap);
}

static const prdb_sdk_optimizer_physical_node_v1 *find_plan_node_by_tag(
    const prdb_sdk_optimizer_unified_plan_v1 *plan, uint8_t tag,
    uint16_t *idx_out) {
    for (uint32_t i = 0; i < plan->node_count; ++i) {
        if (plan->nodes[i].op_tag == tag) {
            if (idx_out != NULL) *idx_out = (uint16_t)i;
            return &plan->nodes[i];
        }
    }
    return NULL;
}

/* Executes an IndexPointScan via ProbeUniqueIndex, returning 1 if handled
 * (0 or 1 row fed to consumer), 0 if caller should fall back to SeqScan. */
static int exec_index_point_probe_stream(
    exec_ctx *ec, const prdb_sdk_executor_relation_v1 *rel,
    const prdb_sdk_optimizer_physical_node_v1 *scan_node,
    stream_row_consumer_fn consumer, void *consumer_ctx,
    int32_t *status_out, uint64_t *rows_out) {
    if (scan_node->key_count == 0 || scan_node->key_count > 8) return 0;
    prdb_sdk_value_v1 kvals[8];
    uint8_t kbufs[8][16];
    for (uint32_t k = 0; k < scan_node->key_count; ++k) {
        const uint8_t *kp = scan_node->key_value_prefixes[k];
        uint32_t klen = scan_node->key_value_prefix_lens[k];
        if (kp == NULL && k == 0 && scan_node->has_predicate) {
            kp = scan_node->predicate_prefix;
            klen = scan_node->predicate_prefix_len;
        }
        if (!decode_plan_scalar_value(kp, klen,
                                      scan_node->key_columns[k].type_code, ec,
                                      &kvals[k], kbufs[k])) {
            return 0;
        }
        if (kvals[k].state != PRDB_SDK_VALUE_STATE_VALUE) {
            *status_out = PRDB_SDK_SQL_DISPATCH_OK;
            if (rows_out != NULL) *rows_out = 0;
            return 1;
        }
    }
    prdb_sdk_value_v1 *cells = (prdb_sdk_value_v1 *)calloc(
        rel->column_count == 0 ? 1 : rel->column_count, sizeof(*cells));
    if (cells == NULL) {
        *status_out = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        return 1;
    }
    uint8_t matched = 0;
    uint8_t row_handle[16] = {0};
    uint32_t cell_count = 0;
    uint64_t resp_len = 0;
    int32_t pst = prdb_sdk_executor_probe_unique_index_v1(
        ec->host, rel->executor_handle, scan_node->index_id, kvals,
        (uint16_t)scan_node->key_count, NULL, 0, ec->req_buf, EXEC_REQ_BYTES,
        ec->batch_buf, EXEC_RESP_BYTES, &resp_len, &matched, row_handle, cells,
        rel->column_count, &cell_count);
    ++ec->ipc_calls;
    if (pst == PRDB_SDK_EXECUTOR_UNAVAILABLE) {
        free(cells);
        return 0;
    }
    if (pst != PRDB_SDK_EXECUTOR_OK) {
        free(cells);
        *status_out = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return 1;
    }
    if (matched && cell_count == rel->column_count) {
        uint8_t stop = 0;
        *status_out = consumer(consumer_ctx, cells, rel->column_count, &stop);
        if (rows_out != NULL) *rows_out = 1;
    } else {
        *status_out = PRDB_SDK_SQL_DISPATCH_OK;
        if (rows_out != NULL) *rows_out = 0;
    }
    free(cells);
    return 1;
}

/* Executes an IndexRangeScan via ScanIndexRange (or ScanIndexOrdered when
 * row_limit > 0), returning 1 if handled, 0 to fall back to SeqScan. */
static int exec_index_range_stream(
    exec_ctx *ec, const prdb_sdk_executor_relation_v1 *rel,
    const prdb_sdk_optimizer_physical_node_v1 *scan_node,
    uint32_t row_limit, stream_row_consumer_fn consumer, void *consumer_ctx,
    int32_t *status_out, uint64_t *rows_out) {
    if (scan_node->key_count != 1) return 0;
    prdb_sdk_value_v1 lval = {0}, uval = {0};
    uint8_t lbuf[16], ubuf[16];
    const prdb_sdk_value_v1 *lp = NULL, *up = NULL;
    if (scan_node->has_lower_bound) {
        if (!decode_plan_scalar_value(scan_node->lower_bound_prefix,
                                      scan_node->lower_bound_prefix_len,
                                      scan_node->key_columns[0].type_code, ec,
                                      &lval, lbuf)) {
            return 0;
        }
        if (lval.state != PRDB_SDK_VALUE_STATE_VALUE) {
            *status_out = PRDB_SDK_SQL_DISPATCH_OK;
            if (rows_out != NULL) *rows_out = 0;
            return 1;
        }
        lp = &lval;
    }
    if (scan_node->has_upper_bound) {
        if (!decode_plan_scalar_value(scan_node->upper_bound_prefix,
                                      scan_node->upper_bound_prefix_len,
                                      scan_node->key_columns[0].type_code, ec,
                                      &uval, ubuf)) {
            return 0;
        }
        if (uval.state != PRDB_SDK_VALUE_STATE_VALUE) {
            *status_out = PRDB_SDK_SQL_DISPATCH_OK;
            if (rows_out != NULL) *rows_out = 0;
            return 1;
        }
        up = &uval;
    }
    if (lp == NULL && up == NULL && row_limit == 0) return 0;

    prdb_sdk_index_range_v1 range = {0};
    uint64_t resp_len = 0;
    int32_t rst = row_limit > 0
                      ? prdb_sdk_executor_scan_index_ordered_v1(
                            ec->host, rel->executor_handle, scan_node->index_id,
                            lp, (uint8_t)scan_node->lower_inclusive, up,
                            (uint8_t)scan_node->upper_inclusive, row_limit,
                            NULL, 0, ec->req_buf, EXEC_REQ_BYTES,
                            ec->batch_buf, EXEC_RESP_BYTES, &resp_len, &range,
                            sizeof(range))
                      : prdb_sdk_executor_scan_index_range_v1(
                            ec->host, rel->executor_handle, scan_node->index_id,
                            lp, (uint8_t)scan_node->lower_inclusive, up,
                            (uint8_t)scan_node->upper_inclusive, NULL, 0,
                            ec->req_buf, EXEC_REQ_BYTES, ec->batch_buf,
                            EXEC_RESP_BYTES, &resp_len, &range, sizeof(range));
    ++ec->ipc_calls;
    if (rst == PRDB_SDK_EXECUTOR_UNAVAILABLE) return 0;
    if (rst != PRDB_SDK_EXECUTOR_OK) {
        *status_out = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return 1;
    }
    prdb_sdk_value_v1 *cells = (prdb_sdk_value_v1 *)calloc(
        rel->column_count == 0 ? 1 : rel->column_count, sizeof(*cells));
    if (cells == NULL) {
        *status_out = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        return 1;
    }
    prdb_sdk_index_range_row_iterator_v1 rit = {0};
    if (prdb_sdk_index_range_rows_begin_v1(&range, &rit, sizeof(rit)) !=
        PRDB_SDK_BATCH_OK) {
        free(cells);
        *status_out = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        return 1;
    }
    uint64_t rcount = 0;
    int32_t cst = PRDB_SDK_SQL_DISPATCH_OK;
    uint8_t stop = 0;
    for (uint32_t r = 0; r < range.row_count && !stop; ++r) {
        prdb_sdk_index_range_row_v1 rrow = {0};
        prdb_sdk_cell_iterator_v1 cit = {0};
        if (prdb_sdk_index_range_row_next_v1(&rit, &rrow, sizeof(rrow)) !=
                PRDB_SDK_BATCH_OK ||
            rrow.cell_count != rel->column_count ||
            prdb_sdk_index_range_row_cells_begin_v1(&rrow, &cit, sizeof(cit)) !=
                PRDB_SDK_BATCH_OK) {
            cst = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            break;
        }
        for (uint32_t c = 0; c < rel->column_count; ++c) {
            if (prdb_sdk_cell_next_v1(&cit, &cells[c], sizeof(cells[c])) !=
                PRDB_SDK_BATCH_OK) {
                cst = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
        }
        if (cst != PRDB_SDK_SQL_DISPATCH_OK) break;
        ++rcount;
        cst = consumer(consumer_ctx, cells, rel->column_count, &stop);
        if (cst != PRDB_SDK_SQL_DISPATCH_OK) break;
    }
    free(cells);
    *status_out = cst;
    if (rows_out != NULL) *rows_out = rcount;
    return 1;
}

/* Executes IndexNestedLoopJoin over an IndexOrderedScan outer relation,
 * streaming outer rows in bounded pages via ScanIndexOrdered and probing the
 * inner index in batches via ScanIndexRanges. Stops early when stream_agg_limit
 * distinct groups are completed. Returns 1 if handled, 0 to fall back. */
static int exec_index_ordered_inlj_stream(
    exec_ctx *ec, const prdb_sdk_executor_relation_v1 *rel_outer,
    const prdb_sdk_executor_relation_v1 *rel_inner,
    const prdb_sdk_optimizer_physical_node_v1 *outer_scan,
    const prdb_sdk_optimizer_physical_node_v1 *inlj_node,
    const prdb_sql_expr *on_cond, const prdb_sql_eval_scope *outer_scopes,
    uint32_t outer_scope_count, const prdb_sdk_sql_column_shape_v1 *combined_cols,
    uint32_t total_cols, subq_runtime *sub_rt, stream_select_ctx *sctx,
    uint32_t stream_agg_limit, int32_t *status_out,
    uint64_t *outer_rows_out, uint64_t *joined_rows_out,
    uint64_t *outer_ipc_out, uint64_t *inner_ipc_out) {
    if (outer_scan->descending != 0 || outer_scan->key_count != 1 ||
        inlj_node->key_count != 1) {
        return 0;
    }
    uint32_t outer_key_ord = outer_scan->key_columns[0].ordinal;
    uint32_t probe_key_ord = inlj_node->key_columns[0].ordinal;
    if (outer_key_ord >= rel_outer->column_count ||
        probe_key_ord >= rel_outer->column_count) {
        return 0;
    }

    uint32_t page_size = stream_agg_limit > 0 ? (stream_agg_limit + 4u) : 64u;
    if (page_size > 128u) page_size = 128u;

    uint8_t *outer_buf = (uint8_t *)malloc(EXEC_RESP_BYTES);
    uint8_t *inner_buf = (uint8_t *)malloc(EXEC_RESP_BYTES);
    prdb_sdk_value_v1 *combined = (prdb_sdk_value_v1 *)calloc(
        total_cols == 0 ? 1 : total_cols, sizeof(*combined));
    prdb_sql_eval_scope *eval_scopes = (prdb_sql_eval_scope *)calloc(
        1 + outer_scope_count, sizeof(*eval_scopes));
    prdb_sdk_value_v1 *outer_rows_cells = (prdb_sdk_value_v1 *)calloc(
        (size_t)page_size * (rel_outer->column_count == 0 ? 1 : rel_outer->column_count),
        sizeof(prdb_sdk_value_v1));
    prdb_sdk_executor_index_probe_v1 probes[128];
    prdb_sdk_value_v1 probe_vals[128];
    uint8_t last_key_bytes[4096];
    prdb_sdk_value_v1 last_key_val = {0};
    int has_last_key = 0;

    if (outer_buf == NULL || inner_buf == NULL || combined == NULL ||
        eval_scopes == NULL || outer_rows_cells == NULL) {
        free(outer_buf); free(inner_buf); free(combined);
        free(eval_scopes); free(outer_rows_cells);
        *status_out = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        return 1;
    }
    eval_scopes[0] = (prdb_sql_eval_scope){combined_cols, combined, total_cols};
    for (uint32_t i = 0; i < outer_scope_count; ++i)
        eval_scopes[1 + i] = outer_scopes[i];

    int handled = 1;
    int32_t st = PRDB_SDK_SQL_DISPATCH_OK;
    uint64_t total_outer = 0, total_joined = 0, o_ipc = 0, i_ipc = 0;
    uint8_t stop = 0;

    while (!stop) {
        int32_t cancelled = 0;
        if (prdb_sdk_executor_check_cancelled_v1(ec->host, &cancelled) !=
                PRDB_SDK_EXECUTOR_OK ||
            cancelled != 0) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            break;
        }
        prdb_sdk_index_range_v1 orange = {0};
        uint64_t oresp_len = 0;
        int32_t ost = prdb_sdk_executor_scan_index_ordered_v1(
            ec->host, rel_outer->executor_handle, outer_scan->index_id,
            has_last_key ? &last_key_val : NULL, 0, NULL, 0, page_size, NULL, 0,
            ec->req_buf, EXEC_REQ_BYTES, outer_buf, EXEC_RESP_BYTES, &oresp_len,
            &orange, sizeof(orange));
        ++ec->ipc_calls;
        ++o_ipc;
        if (ost == PRDB_SDK_EXECUTOR_UNAVAILABLE) {
            if (total_outer == 0) handled = 0;
            else st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            break;
        }
        if (ost != PRDB_SDK_EXECUTOR_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            break;
        }
        if (orange.row_count == 0) break;

        prdb_sdk_index_range_row_iterator_v1 orit = {0};
        if (prdb_sdk_index_range_rows_begin_v1(&orange, &orit, sizeof(orit)) !=
            PRDB_SDK_BATCH_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            break;
        }
        uint32_t n_outer = 0;
        uint32_t n_probes = 0;
        uint32_t probe_to_outer[128];
        for (uint32_t r = 0; r < orange.row_count && n_outer < page_size; ++r) {
            prdb_sdk_index_range_row_v1 rrow = {0};
            prdb_sdk_cell_iterator_v1 cit = {0};
            if (prdb_sdk_index_range_row_next_v1(&orit, &rrow, sizeof(rrow)) !=
                    PRDB_SDK_BATCH_OK ||
                rrow.cell_count != rel_outer->column_count ||
                prdb_sdk_index_range_row_cells_begin_v1(&rrow, &cit,
                                                        sizeof(cit)) !=
                    PRDB_SDK_BATCH_OK) {
                st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
            prdb_sdk_value_v1 *rcells =
                outer_rows_cells + (size_t)n_outer * rel_outer->column_count;
            for (uint32_t c = 0; c < rel_outer->column_count; ++c) {
                if (prdb_sdk_cell_next_v1(&cit, &rcells[c],
                                          sizeof(rcells[c])) !=
                    PRDB_SDK_BATCH_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
            }
            if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
            if (rcells[probe_key_ord].state == PRDB_SDK_VALUE_STATE_VALUE) {
                probe_vals[n_probes] = rcells[probe_key_ord];
                probes[n_probes].struct_size = sizeof(probes[0]);
                probes[n_probes].abi_version = PRDB_SDK_EXECUTOR_ABI_V1_VERSION;
                probes[n_probes].values = &probe_vals[n_probes];
                probes[n_probes].value_count = 1;
                probe_to_outer[n_probes] = n_outer;
                ++n_probes;
            }
            ++n_outer;
        }
        if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
        total_outer += n_outer;

        /* Save last outer key for pagination if needed */
        prdb_sdk_value_v1 lk =
            outer_rows_cells[(size_t)(n_outer - 1) * rel_outer->column_count +
                             outer_key_ord];
        if (lk.state == PRDB_SDK_VALUE_STATE_VALUE &&
            lk.data_len <= sizeof(last_key_bytes)) {
            if (lk.data_len > 0 && lk.data != NULL)
                memcpy(last_key_bytes, lk.data, (size_t)lk.data_len);
            last_key_val = lk;
            last_key_val.data = lk.data_len > 0 ? last_key_bytes : NULL;
            has_last_key = 1;
        }

        if (n_probes > 0) {
            prdb_sdk_index_ranges_v1 iranges = {0};
            uint64_t iresp_len = 0;
            int32_t ist = prdb_sdk_executor_scan_index_ranges_v1(
                ec->host, rel_inner->executor_handle, inlj_node->index_id,
                probes, (uint16_t)n_probes, NULL, 0, ec->req_buf,
                EXEC_REQ_BYTES, inner_buf, EXEC_RESP_BYTES, &iresp_len,
                &iranges, sizeof(iranges));
            ++ec->ipc_calls;
            ++i_ipc;
            if (ist == PRDB_SDK_EXECUTOR_UNAVAILABLE) {
                if (total_joined == 0) handled = 0;
                else st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
            if (ist != PRDB_SDK_EXECUTOR_OK) {
                st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
            prdb_sdk_index_ranges_group_iterator_v1 git = {0};
            if (prdb_sdk_index_ranges_groups_begin_v1(&iranges, &git,
                                                      sizeof(git)) !=
                PRDB_SDK_BATCH_OK) {
                st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
            for (uint32_t g = 0; g < iranges.group_count && !stop; ++g) {
                prdb_sdk_index_range_v1 grp = {0};
                if (prdb_sdk_index_ranges_group_next_v1(&git, &grp,
                                                        sizeof(grp)) !=
                    PRDB_SDK_BATCH_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                uint32_t oidx = probe_to_outer[g];
                const prdb_sdk_value_v1 *ocells =
                    outer_rows_cells + (size_t)oidx * rel_outer->column_count;
                if (rel_outer->column_count > 0) {
                    memcpy(combined, ocells,
                           rel_outer->column_count * sizeof(prdb_sdk_value_v1));
                }
                prdb_sdk_index_range_row_iterator_v1 irit = {0};
                if (prdb_sdk_index_range_rows_begin_v1(&grp, &irit,
                                                       sizeof(irit)) !=
                    PRDB_SDK_BATCH_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                for (uint32_t ir = 0; ir < grp.row_count && !stop; ++ir) {
                    prdb_sdk_index_range_row_v1 irow = {0};
                    prdb_sdk_cell_iterator_v1 icit = {0};
                    if (prdb_sdk_index_range_row_next_v1(&irit, &irow,
                                                         sizeof(irow)) !=
                            PRDB_SDK_BATCH_OK ||
                        irow.cell_count != rel_inner->column_count ||
                        prdb_sdk_index_range_row_cells_begin_v1(
                            &irow, &icit, sizeof(icit)) != PRDB_SDK_BATCH_OK) {
                        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                        break;
                    }
                    for (uint32_t c = 0; c < rel_inner->column_count; ++c) {
                        if (prdb_sdk_cell_next_v1(
                                &icit,
                                &combined[rel_outer->column_count + c],
                                sizeof(prdb_sdk_value_v1)) !=
                            PRDB_SDK_BATCH_OK) {
                            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                            break;
                        }
                    }
                    if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
                    if (on_cond != NULL) {
                        prdb_sql_eval_row_set rctx = {
                            eval_scopes, 1 + outer_scope_count, ec->params,
                            ec->param_count, ec->param_meta, NULL, 0,
                            eval_subquery_cb, sub_rt};
                        uint32_t truth = 0;
                        if (prdb_sql_eval_truth_v1(on_cond, &rctx, &truth) !=
                            PRDB_SDK_SQL_EVAL_OK) {
                            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                            break;
                        }
                        if (truth != PRDB_SDK_SQL_TRUTH_TRUE) continue;
                    }
                    ++total_joined;
                    st = stream_select_consume_row(sctx, combined, total_cols,
                                                   &stop);
                    if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
                    if (stream_agg_limit > 0 && sctx->g_cnt > stream_agg_limit) {
                        /* First stream_agg_limit ascending groups are complete;
                         * discard the (limit + 1)-th partial group and stop. */
                        stream_group_entry *drop =
                            &sctx->groups[sctx->g_cnt - 1];
                        if (drop->gkeys != NULL) {
                            for (uint32_t k = 0; k < sctx->sel->group_by_count;
                                 ++k) {
                                prdb_sql_owned_val_free(&drop->gkeys[k]);
                            }
                            free(drop->gkeys);
                        }
                        free(drop->accs);
                        --sctx->g_cnt;
                        stop = 1;
                    }
                }
                if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
            }
            if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
        }
        if (n_outer < page_size || !has_last_key) break;
    }

    free(outer_buf);
    free(inner_buf);
    free(combined);
    free(eval_scopes);
    free(outer_rows_cells);
    *status_out = st;
    if (outer_rows_out != NULL) *outer_rows_out = total_outer;
    if (joined_rows_out != NULL) *joined_rows_out = total_joined;
    if (outer_ipc_out != NULL) *outer_ipc_out = o_ipc;
    if (inner_ipc_out != NULL) *inner_ipc_out = i_ipc;
    return handled;
}

/* --- SELECT execution --- */

static int32_t exec_select_to_table(exec_ctx *ec, prdb_sql_select_ast *sel,
                                    const prdb_sql_eval_scope *outer_scopes,
                                    uint32_t outer_scope_count,
                                    mat_table *out_table) {
    uint32_t saved_cte_count = ec->cte_count;
    int32_t st = PRDB_SDK_SQL_DISPATCH_OK;

    if (sel->cte_count > 0) {
        cte_entry *nc = (cte_entry *)realloc(
            ec->ctes, (ec->cte_count + sel->cte_count) * sizeof(cte_entry));
        if (nc == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        ec->ctes = nc;
        for (uint32_t i = 0; i < sel->cte_count; ++i) {
            cte_entry *ce = &ec->ctes[ec->cte_count];
            ce->name = sel->ctes[i].name;
            ce->name_len = sel->ctes[i].name_len;
            mat_table_init(&ce->data, 64 * 1024 * 1024);
            st = exec_select_to_table(ec, sel->ctes[i].query, outer_scopes,
                                      outer_scope_count, &ce->data);
            if (st != PRDB_SDK_SQL_DISPATCH_OK) goto cleanup_ctes;
            for (uint32_t c = 0;
                 c < sel->ctes[i].col_name_count && c < ce->data.col_count;
                 ++c) {
                ce->data.cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
                    &ce->data.arena, sel->ctes[i].col_names[c],
                    sel->ctes[i].col_name_lens[c]);
                ce->data.cols[c].name_len = sel->ctes[i].col_name_lens[c];
            }
            ++ec->cte_count;
        }
    }

    mat_table from_t;
    mat_table_init(&from_t, 64 * 1024 * 1024);
    table_slice *slices = NULL;
    uint32_t slice_cnt = 0;
    int use_stream = 0;
    int is_stream_join = 0;
    prdb_sdk_executor_relation_v1 rel_l = {0}, rel_r = {0};
    uint8_t (*scan_column_ids)[16] = NULL;
    uint32_t join_left_cols = 0, join_right_cols = 0;
    prdb_sql_expr *join_eq_left = NULL, *join_eq_right = NULL;

    if (sel->from != NULL) {
        if (sel->from->kind == PRDB_SQL_TREF_BASE &&
            !is_cte_ref(ec, sel->from)) {
            const uint8_t *sc = sel->from->u.base.schema != NULL
                                    ? sel->from->u.base.schema
                                    : ec->schema;
            uint32_t sc_len = sel->from->u.base.schema != NULL
                                  ? sel->from->u.base.schema_len
                                  : ec->schema_len;
            st = resolve_base_relation_meta(
                ec, sc, sc_len, sel->from->u.base.name,
                sel->from->u.base.name_len, &rel_l, &from_t, &scan_column_ids);
            if (st != PRDB_SDK_SQL_DISPATCH_OK) {
                mat_table_free(&from_t);
                goto cleanup_ctes;
            }
            slices = (table_slice *)calloc(1, sizeof(*slices));
            if (slices == NULL) {
                mat_table_free(&from_t);
                st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                goto cleanup_ctes;
            }
            slices[0] = (table_slice){
                sel->from->u.base.name, sel->from->u.base.name_len,
                sel->from->u.base.alias, sel->from->u.base.alias_len,
                0, from_t.col_count};
            slice_cnt = 1;
            use_stream = 1;
        } else if (sel->from->kind == PRDB_SQL_TREF_JOIN &&
                   sel->from->u.join.join_kind == PRDB_SQL_JOIN_INNER &&
                   sel->from->u.join.left->kind == PRDB_SQL_TREF_BASE &&
                   !is_cte_ref(ec, sel->from->u.join.left) &&
                   sel->from->u.join.right->kind == PRDB_SQL_TREF_BASE &&
                   !is_cte_ref(ec, sel->from->u.join.right)) {
            const prdb_sql_table_ref *lref = sel->from->u.join.left;
            const prdb_sql_table_ref *rref = sel->from->u.join.right;
            mat_table lmeta, rmeta;
            mat_table_init(&lmeta, 4 * 1024 * 1024);
            mat_table_init(&rmeta, 4 * 1024 * 1024);
            const uint8_t *lsc =
                lref->u.base.schema != NULL ? lref->u.base.schema : ec->schema;
            uint32_t lsc_len = lref->u.base.schema != NULL
                                   ? lref->u.base.schema_len
                                   : ec->schema_len;
            const uint8_t *rsc =
                rref->u.base.schema != NULL ? rref->u.base.schema : ec->schema;
            uint32_t rsc_len = rref->u.base.schema != NULL
                                   ? rref->u.base.schema_len
                                   : ec->schema_len;
            st = resolve_base_relation_meta(ec, lsc, lsc_len, lref->u.base.name,
                                            lref->u.base.name_len, &rel_l,
                                            &lmeta, NULL);
            if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                st = resolve_base_relation_meta(
                    ec, rsc, rsc_len, rref->u.base.name, rref->u.base.name_len,
                    &rel_r, &rmeta, NULL);
            }
            if (st != PRDB_SDK_SQL_DISPATCH_OK) {
                mat_table_free(&lmeta);
                mat_table_free(&rmeta);
                mat_table_free(&from_t);
                goto cleanup_ctes;
            }
            join_left_cols = lmeta.col_count;
            join_right_cols = rmeta.col_count;
            uint32_t total_cols = join_left_cols + join_right_cols;
            from_t.col_count = total_cols;
            from_t.cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
                total_cols == 0 ? 1 : total_cols,
                sizeof(prdb_sdk_sql_column_shape_v1));
            slices = (table_slice *)calloc(2, sizeof(table_slice));
            if (from_t.cols == NULL || slices == NULL) {
                mat_table_free(&lmeta);
                mat_table_free(&rmeta);
                mat_table_free(&from_t);
                free(slices);
                st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                goto cleanup_ctes;
            }
            for (uint32_t c = 0; c < join_left_cols; ++c) {
                from_t.cols[c] = lmeta.cols[c];
                from_t.cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
                    &from_t.arena, lmeta.cols[c].name, lmeta.cols[c].name_len);
            }
            for (uint32_t c = 0; c < join_right_cols; ++c) {
                from_t.cols[join_left_cols + c] = rmeta.cols[c];
                from_t.cols[join_left_cols + c].name =
                    (const uint8_t *)prdb_sql_arena_strdup(
                        &from_t.arena, rmeta.cols[c].name,
                        rmeta.cols[c].name_len);
            }
            slices[0] = (table_slice){
                lref->u.base.name, lref->u.base.name_len,
                lref->u.base.alias, lref->u.base.alias_len,
                0, join_left_cols};
            slices[1] = (table_slice){
                rref->u.base.name, rref->u.base.name_len,
                rref->u.base.alias, rref->u.base.alias_len,
                join_left_cols, join_right_cols};
            slice_cnt = 2;
            mat_table_free(&lmeta);
            mat_table_free(&rmeta);

            bind_scope *jscopes = (bind_scope *)calloc(
                1 + outer_scope_count, sizeof(bind_scope));
            if (jscopes != NULL) {
                jscopes[0] = (bind_scope){from_t.cols, total_cols, slices, 2};
                for (uint32_t i = 0; i < outer_scope_count; ++i) {
                    jscopes[1 + i] = (bind_scope){
                        outer_scopes[i].columns, outer_scopes[i].column_count,
                        NULL, 0};
                }
                bind_env jbenv = {
                    jscopes, 1 + outer_scope_count, NULL, 0, NULL, 0};
                if (sel->from->u.join.on_cond == NULL ||
                    bind_expr(sel->from->u.join.on_cond, &jbenv) ==
                        PRDB_SDK_SQL_BIND_OK) {
                    prdb_sql_expr **conjs = NULL;
                    uint32_t conj_cnt = 0, conj_cap = 0;
                    collect_conjuncts(sel->from->u.join.on_cond, &conjs,
                                      &conj_cnt, &conj_cap);
                    for (uint32_t i = 0; i < conj_cnt; ++i) {
                        prdb_sql_expr *c = conjs[i];
                        if (c->kind == PRDB_SQL_EXPR_BINARY &&
                            c->u.binary.op == PRDB_SQL_BOP_EQ) {
                            int lm = expr_side_mask(c->u.binary.left,
                                                    join_left_cols);
                            int rm = expr_side_mask(c->u.binary.right,
                                                    join_left_cols);
                            if (lm == 1 && rm == 2) {
                                join_eq_left = c->u.binary.left;
                                join_eq_right = c->u.binary.right;
                                break;
                            } else if (lm == 2 && rm == 1) {
                                join_eq_left = c->u.binary.right;
                                join_eq_right = c->u.binary.left;
                                break;
                            }
                        }
                    }
                    free(conjs);
                }
                free(jscopes);
            }
            if (join_eq_left != NULL && join_eq_right != NULL) {
                use_stream = 1;
                is_stream_join = 1;
            } else {
                mat_table_free(&from_t);
                mat_table_init(&from_t, 64 * 1024 * 1024);
                free(slices);
                slices = NULL;
                slice_cnt = 0;
                st = materialize_from_ref(ec, sel->from, outer_scopes,
                                          outer_scope_count, &from_t, &slices,
                                          &slice_cnt);
                if (st != PRDB_SDK_SQL_DISPATCH_OK) {
                    mat_table_free(&from_t);
                    free(slices);
                    goto cleanup_ctes;
                }
            }
        } else {
            st = materialize_from_ref(ec, sel->from, outer_scopes,
                                      outer_scope_count, &from_t, &slices,
                                      &slice_cnt);
            if (st != PRDB_SDK_SQL_DISPATCH_OK) {
                mat_table_free(&from_t);
                free(slices);
                goto cleanup_ctes;
            }
        }
    } else {
        /* SELECT without FROM: 1 empty row */
        uint8_t dummy = 0;
        mat_table_append_row(&from_t, (const prdb_sdk_value_v1 *)&dummy, NULL);
    }

    /* Expand * items */
    uint32_t exp_cap = sel->item_count + from_t.col_count;
    prdb_sql_select_item *proj = (prdb_sql_select_item *)calloc(
        exp_cap == 0 ? 1 : exp_cap, sizeof(prdb_sql_select_item));
    uint32_t proj_cnt = 0;
    if (proj == NULL) {
        mat_table_free(&from_t);
        free(slices);
        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        goto cleanup_ctes;
    }
    for (uint32_t i = 0; i < sel->item_count; ++i) {
        if (sel->items[i].is_star) {
            for (uint32_t c = 0; c < from_t.col_count; ++c) {
                prdb_sql_expr *ce = (prdb_sql_expr *)prdb_sql_arena_alloc(
                    &out_table->arena, sizeof(prdb_sql_expr), 8);
                if (ce == NULL) {
                    free(proj); mat_table_free(&from_t); free(slices);
                    st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                    goto cleanup_ctes;
                }
                ce->kind = PRDB_SQL_EXPR_COLUMN;
                ce->u.col.col_name = from_t.cols[c].name;
                ce->u.col.col_name_len = from_t.cols[c].name_len;
                ce->u.col.scope_depth = 0;
                ce->u.col.col_ordinal = c;
                ce->bound_type = from_t.cols[c].type_code;
                ce->bound_precision = from_t.cols[c].decimal_precision;
                ce->bound_scale = from_t.cols[c].decimal_scale;
                ce->is_bound = 1;
                proj[proj_cnt].expr = ce;
                proj[proj_cnt].alias = from_t.cols[c].name;
                proj[proj_cnt].alias_len = from_t.cols[c].name_len;
                ++proj_cnt;
            }
        } else {
            proj[proj_cnt++] = sel->items[i];
        }
    }

    /* Bind expressions */
    bind_scope *bscopes =
        (bind_scope *)calloc(1 + outer_scope_count, sizeof(bind_scope));
    agg_collector aggs = {0};
    if (bscopes == NULL) {
        free(proj); mat_table_free(&from_t); free(slices);
        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        goto cleanup_ctes;
    }
    bscopes[0] = (bind_scope){from_t.cols, from_t.col_count, slices, slice_cnt};
    for (uint32_t i = 0; i < outer_scope_count; ++i) {
        bscopes[1 + i] = (bind_scope){
            outer_scopes[i].columns, outer_scopes[i].column_count, NULL, 0};
    }
    bind_env benv = {bscopes, 1 + outer_scope_count, proj, proj_cnt, &aggs, 0};

    if (bind_expr(sel->where_expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        goto cleanup_bind;
    }
    for (uint32_t i = 0; i < sel->group_by_count; ++i) {
        if (bind_expr(sel->group_by[i], &benv) != PRDB_SDK_SQL_BIND_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            goto cleanup_bind;
        }
    }
    benv.allow_agg = 1;
    for (uint32_t i = 0; i < proj_cnt; ++i) {
        if (bind_expr(proj[i].expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            goto cleanup_bind;
        }
    }
    if (bind_expr(sel->having_expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        goto cleanup_bind;
    }
    for (uint32_t i = 0; i < sel->order_by_count; ++i) {
        prdb_sql_expr *oe = sel->order_by[i].expr;
        /* Check if oe is an unqualified identifier matching a projection alias */
        if (oe->kind == PRDB_SQL_EXPR_COLUMN && oe->u.col.table_name == NULL) {
            int matched_alias = 0;
            for (uint32_t p = 0; p < proj_cnt; ++p) {
                if (proj[p].alias != NULL &&
                    bytes_ieq(oe->u.col.col_name, oe->u.col.col_name_len,
                              proj[p].alias, proj[p].alias_len)) {
                    sel->order_by[i].expr = proj[p].expr;
                    matched_alias = 1;
                    break;
                }
            }
            if (matched_alias) continue;
        }
        if (bind_expr(oe, &benv) != PRDB_SDK_SQL_BIND_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            goto cleanup_bind;
        }
    }

    int has_distinct_agg = 0;
    for (uint32_t a = 0; a < aggs.count; ++a) {
        if (aggs.aggs[a]->u.agg.distinct) {
            has_distinct_agg = 1;
            break;
        }
    }
    if (use_stream && has_distinct_agg) {
        mat_table_free(&from_t);
        mat_table_init(&from_t, 64 * 1024 * 1024);
        free(slices);
        slices = NULL;
        slice_cnt = 0;
        st = materialize_from_ref(ec, sel->from, outer_scopes,
                                  outer_scope_count, &from_t, &slices,
                                  &slice_cnt);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) goto cleanup_bind;
        use_stream = 0;
        is_stream_join = 0;
    }

    /* Filter rows via WHERE (non-streaming fallback) */
    uint32_t *filtered_rows =
        use_stream ? NULL
                   : (uint32_t *)malloc(
                         (from_t.row_count == 0 ? 1 : from_t.row_count) *
                         sizeof(uint32_t));
    uint32_t filtered_cnt = 0;
    prdb_sql_eval_scope *eval_scopes = (prdb_sql_eval_scope *)calloc(
        1 + outer_scope_count, sizeof(prdb_sql_eval_scope));
    if ((!use_stream && filtered_rows == NULL) || eval_scopes == NULL) {
        free(filtered_rows); free(eval_scopes);
        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        goto cleanup_bind;
    }
    for (uint32_t i = 0; i < outer_scope_count; ++i)
        eval_scopes[1 + i] = outer_scopes[i];
    subq_runtime sub_rt = {ec, NULL, 0, 0};

    if (!use_stream) {
        for (uint32_t r = 0; r < from_t.row_count; ++r) {
            if (sel->where_expr != NULL) {
                eval_scopes[0] = (prdb_sql_eval_scope){
                    from_t.cols, from_t.rows[r].cells, from_t.col_count};
                prdb_sql_eval_row_set rctx = {
                    eval_scopes, 1 + outer_scope_count, ec->params,
                    ec->param_count, ec->param_meta, NULL, 0,
                    eval_subquery_cb, &sub_rt};
                uint32_t truth = 0;
                if (prdb_sql_eval_truth_v1(sel->where_expr, &rctx, &truth) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    goto cleanup_eval;
                }
                if (truth != PRDB_SDK_SQL_TRUTH_TRUE) continue;
            }
            filtered_rows[filtered_cnt++] = r;
        }
    }

    /* Set up output table columns */
    out_table->col_count = proj_cnt;
    out_table->cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
        proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sdk_sql_column_shape_v1));
    if (out_table->cols == NULL) {
        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        goto cleanup_eval;
    }
    for (uint32_t p = 0; p < proj_cnt; ++p) {
        uint8_t name_buf[32];
        const uint8_t *cname = proj[p].alias;
        uint32_t clen = proj[p].alias_len;
        if (cname == NULL && proj[p].expr->kind == PRDB_SQL_EXPR_COLUMN) {
            cname = proj[p].expr->u.col.col_name;
            clen = proj[p].expr->u.col.col_name_len;
        }
        if (cname == NULL) {
            int n = 0;
            uint32_t v = p + 1;
            name_buf[n++] = 'c';
            name_buf[n++] = 'o';
            name_buf[n++] = 'l';
            name_buf[n++] = '_';
            uint8_t tmp[12];
            int tc = 0;
            do { tmp[tc++] = (uint8_t)('0' + (v % 10)); v /= 10; } while (v);
            while (tc > 0) name_buf[n++] = tmp[--tc];
            cname = name_buf;
            clen = (uint32_t)n;
        }
        out_table->cols[p].name = (const uint8_t *)prdb_sql_arena_strdup(
            &out_table->arena, cname, clen);
        out_table->cols[p].name_len = clen;
        out_table->cols[p].ordinal = p;
        out_table->cols[p].type_code =
            proj[p].expr->bound_type == 0 ? PRDB_SDK_VALUE_TYPE_BIGINT
                                          : proj[p].expr->bound_type;
        out_table->cols[p].decimal_precision = proj[p].expr->bound_precision;
        out_table->cols[p].decimal_scale = proj[p].expr->bound_scale;
    }

    /* Grouping / Aggregation or Row Projection */
    int is_grouped = (sel->group_by_count > 0 || aggs.count > 0);
    mat_table pre_sort_t;
    mat_table_init(&pre_sort_t, 64 * 1024 * 1024);
    pre_sort_t.col_count = out_table->col_count;
    pre_sort_t.cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
        out_table->col_count == 0 ? 1 : out_table->col_count,
        sizeof(prdb_sdk_sql_column_shape_v1));
    if (pre_sort_t.cols == NULL) {
        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        goto cleanup_eval;
    }
    memcpy(pre_sort_t.cols, out_table->cols,
           out_table->col_count * sizeof(prdb_sdk_sql_column_shape_v1));

    /* Also track order-by keys alongside pre_sort_t rows */
    sort_row_item *sort_items = NULL;
    uint32_t sort_cap = 0;

    if (use_stream) {
        prdb_sdk_value_v1 *pvals = (prdb_sdk_value_v1 *)calloc(
            proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sdk_value_v1));
        prdb_sql_owned_val *povals = (prdb_sql_owned_val *)calloc(
            proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sql_owned_val));
        uint32_t *sht =
            is_grouped ? (uint32_t *)malloc(16 * sizeof(uint32_t)) : NULL;
        if (pvals == NULL || povals == NULL || (is_grouped && sht == NULL)) {
            free(pvals); free(povals); free(sht);
            mat_table_free(&pre_sort_t);
            st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            goto cleanup_eval;
        }
        if (sht != NULL) memset(sht, 0xff, 16 * sizeof(uint32_t));
        stream_select_ctx sctx = {
            ec, sel, from_t.cols, from_t.col_count, eval_scopes,
            outer_scope_count, &sub_rt, proj, proj_cnt, &aggs, is_grouped,
            out_table, &pre_sort_t, &sort_items, &sort_cap, 0, pvals, povals,
            NULL, 0, 0, sht, NULL, is_grouped ? 16 : 0, {0}};
        prdb_sql_arena_init(&sctx.rep_arena, 256 * 1024 * 1024);

        prdb_sdk_optimizer_unified_plan_v1 *opt_plan = NULL;
        uint8_t *opt_resp_buf = NULL;
        int has_opt_plan = 0;
        int32_t plan_to_prof[PRDB_SDK_OPTIMIZER_MAX_PHYSICAL_NODES];
        for (uint32_t pi = 0; pi < PRDB_SDK_OPTIMIZER_MAX_PHYSICAL_NODES; ++pi)
            plan_to_prof[pi] = -1;

        if (ec->host->optimizer_request != NULL) {
            opt_plan = (prdb_sdk_optimizer_unified_plan_v1 *)calloc(
                1, sizeof(*opt_plan));
            opt_resp_buf = (uint8_t *)malloc(EXEC_RESP_BYTES);
            if (opt_plan != NULL && opt_resp_buf != NULL) {
                uint64_t pt0 = ec->profiler != NULL ? prof_now_ns() : 0;
                has_opt_plan = try_optimize_select(
                    ec, sel, slices, slice_cnt, from_t.cols, from_t.col_count,
                    join_eq_left, join_eq_right, is_stream_join, &aggs,
                    is_grouped, opt_plan, opt_resp_buf, EXEC_RESP_BYTES);
                if (ec->profiler != NULL) {
                    ec->profiler->plan_ns += prof_now_ns() - pt0;
                }
            }
        }
        if (ec->profiler != NULL) {
            if (has_opt_plan) {
                prof_populate_from_plan_node(ec->profiler, opt_plan,
                                             opt_plan->root_index, 0,
                                             plan_to_prof);
            } else {
                prof_add_node(ec->profiler, 0,
                              is_stream_join ? "HashJoin (fallback)"
                                             : "SeqScan (fallback)",
                              NULL, 0, 0.0, 0.0);
            }
            if (!ec->profiler->analyze) {
                free(opt_plan);
                free(opt_resp_buf);
                free(pvals); free(povals); free(sht);
                prdb_sql_arena_free(&sctx.rep_arena);
                mat_table_free(&pre_sort_t);
                goto cleanup_eval;
            }
        }

        uint64_t scan_t0 = ec->profiler != NULL ? prof_now_ns() : 0;
        uint64_t ipc0 = ec->ipc_calls;
        uint64_t batch0 = ec->batches_fetched;
        int handled_by_opt = 0;
        uint64_t opt_scan_rows = 0;

        if (!is_stream_join) {
            if (has_opt_plan) {
                uint16_t nidx = 0;
                const prdb_sdk_optimizer_physical_node_v1 *en =
                    find_plan_node_by_tag(
                        opt_plan, PRDB_OPTIMIZER_PHYSICAL_OP_EMPTY_RESULT,
                        &nidx);
                if (en != NULL) {
                    handled_by_opt = 1;
                    st = PRDB_SDK_SQL_DISPATCH_OK;
                }
                if (!handled_by_opt) {
                    const prdb_sdk_optimizer_physical_node_v1 *pn =
                        find_plan_node_by_tag(
                            opt_plan,
                            PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_POINT_SCAN,
                            &nidx);
                    if (pn != NULL) {
                        handled_by_opt = exec_index_point_probe_stream(
                            ec, &rel_l, pn, stream_select_consume_row, &sctx,
                            &st, &opt_scan_rows);
                        if (handled_by_opt && ec->profiler != NULL &&
                            plan_to_prof[nidx] >= 0) {
                            sql_profile_node *pr =
                                &ec->profiler->nodes[plan_to_prof[nidx]];
                            pr->actual_rows += opt_scan_rows;
                            pr->elapsed_ns += prof_now_ns() - scan_t0;
                            pr->ipc_calls += ec->ipc_calls - ipc0;
                        }
                    }
                }
                if (!handled_by_opt) {
                    const prdb_sdk_optimizer_physical_node_v1 *rn =
                        find_plan_node_by_tag(
                            opt_plan,
                            PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_RANGE_SCAN,
                            &nidx);
                    if (rn != NULL) {
                        uint32_t rlim = 0;
                        if (sel->has_limit && sel->offset == 0 && !is_grouped &&
                            sel->order_by_count == 0 && !sel->distinct &&
                            find_plan_node_by_tag(
                                opt_plan, PRDB_OPTIMIZER_PHYSICAL_OP_FILTER,
                                NULL) == NULL) {
                            rlim = sel->limit;
                        }
                        handled_by_opt = exec_index_range_stream(
                            ec, &rel_l, rn, rlim, stream_select_consume_row,
                            &sctx, &st, &opt_scan_rows);
                        if (handled_by_opt && ec->profiler != NULL &&
                            plan_to_prof[nidx] >= 0) {
                            sql_profile_node *pr =
                                &ec->profiler->nodes[plan_to_prof[nidx]];
                            pr->actual_rows += opt_scan_rows;
                            pr->elapsed_ns += prof_now_ns() - scan_t0;
                            pr->ipc_calls += ec->ipc_calls - ipc0;
                        }
                    }
                }
            }
            if (!handled_by_opt) {
                uint16_t scan_ordinals[PRDB_SDK_SQL_MAX_RELATION_COLUMNS];
                scan_projection projection = select_scan_projection(
                    sel, proj, proj_cnt, rel_l.column_count, scan_column_ids,
                    scan_ordinals);
                uint64_t bytes0 = ec->batch_bytes;
                uint64_t rows0 = ec->scan_rows_delivered;
                st = stream_base_relation(ec, &rel_l, &projection,
                                          stream_select_consume_row, &sctx);
                if (ec->profiler != NULL) {
                    uint16_t sidx = 0;
                    int32_t pslot = 0;
                    if (has_opt_plan &&
                        find_plan_node_by_tag(
                            opt_plan, PRDB_OPTIMIZER_PHYSICAL_OP_SEQ_SCAN,
                            &sidx) != NULL &&
                        plan_to_prof[sidx] >= 0) {
                        pslot = plan_to_prof[sidx];
                    }
                    if (pslot >= 0 && (uint32_t)pslot < ec->profiler->node_count) {
                        sql_profile_node *pr = &ec->profiler->nodes[pslot];
                        pr->elapsed_ns += prof_now_ns() - scan_t0;
                        pr->ipc_calls += ec->ipc_calls - ipc0;
                        pr->batches += ec->batches_fetched - batch0;
                        pr->actual_rows += ec->scan_rows_delivered - rows0;
                        pr->batch_bytes += ec->batch_bytes - bytes0;
                        pr->scan_cols = projection.count != 0
                                            ? projection.count : rel_l.column_count;
                    }
                }
            }
        } else {
            if (has_opt_plan) {
                uint16_t inlj_idx = 0, ord_idx = 0;
                const prdb_sdk_optimizer_physical_node_v1 *inlj =
                    find_plan_node_by_tag(
                        opt_plan,
                        PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_NESTED_LOOP_JOIN,
                        &inlj_idx);
                const prdb_sdk_optimizer_physical_node_v1 *ord_scan =
                    inlj != NULL && inlj->left_child < opt_plan->node_count &&
                            opt_plan->nodes[inlj->left_child].op_tag ==
                                PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_ORDERED_SCAN
                        ? &opt_plan->nodes[inlj->left_child]
                        : NULL;
                if (ord_scan != NULL) ord_idx = inlj->left_child;
                if (inlj != NULL && ord_scan != NULL &&
                    ord_scan->relation_index == 0 &&
                    inlj->relation_index == 1) {
                    uint32_t sagg_lim = 0;
                    if (is_grouped && sel->has_limit && sel->offset == 0 &&
                        sel->having_expr == NULL &&
                        find_plan_node_by_tag(
                            opt_plan,
                            PRDB_OPTIMIZER_PHYSICAL_OP_STREAM_AGGREGATE,
                            NULL) != NULL) {
                        sagg_lim = sel->limit;
                    }
                    uint64_t o_rows = 0, j_rows = 0, o_ipc = 0, i_ipc = 0;
                    handled_by_opt = exec_index_ordered_inlj_stream(
                        ec, &rel_l, &rel_r, ord_scan, inlj,
                        sel->from->u.join.on_cond, outer_scopes,
                        outer_scope_count, from_t.cols, from_t.col_count,
                        &sub_rt, &sctx, sagg_lim, &st, &o_rows, &j_rows,
                        &o_ipc, &i_ipc);
                    if (handled_by_opt && ec->profiler != NULL) {
                        uint64_t dt = prof_now_ns() - scan_t0;
                        if (plan_to_prof[ord_idx] >= 0) {
                            sql_profile_node *pr =
                                &ec->profiler->nodes[plan_to_prof[ord_idx]];
                            pr->actual_rows += o_rows;
                            pr->ipc_calls += o_ipc;
                            pr->elapsed_ns += dt / 2;
                        }
                        if (plan_to_prof[inlj_idx] >= 0) {
                            sql_profile_node *pr =
                                &ec->profiler->nodes[plan_to_prof[inlj_idx]];
                            pr->actual_rows += j_rows;
                            pr->ipc_calls += i_ipc;
                            pr->elapsed_ns += dt;
                        }
                    }
                }
            }
            if (!handled_by_opt) {
            prdb_sdk_value_v1 *jcombined = (prdb_sdk_value_v1 *)calloc(
                from_t.col_count == 0 ? 1 : from_t.col_count,
                sizeof(prdb_sdk_value_v1));
            prdb_sql_eval_scope *jeval_scopes = (prdb_sql_eval_scope *)calloc(
                1 + outer_scope_count, sizeof(prdb_sql_eval_scope));
            if (jcombined == NULL || jeval_scopes == NULL) {
                free(jcombined); free(jeval_scopes);
                st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            } else {
                jeval_scopes[0] = (prdb_sql_eval_scope){
                    from_t.cols, jcombined, from_t.col_count};
                for (uint32_t i = 0; i < outer_scope_count; ++i)
                    jeval_scopes[1 + i] = outer_scopes[i];

                /* Try streaming left into bounded build table and probing right
                 * in a single streaming pass; fall back to external spill hash
                 * join if left exceeds the build budget. When spill_request is
                 * unavailable, allow a larger in-memory build budget. */
                mat_table left_build;
                size_t build_mem_limit =
                    ec->host->spill_request == NULL
                        ? (64u * 1024u * 1024u)
                        : (16u * 1024u * 1024u);
                mat_table_init(&left_build, build_mem_limit);
                left_build.col_count = join_left_cols;
                base_scan_stream lstream;
                int fell_back_to_spill = 0;
                uint32_t build_row_limit =
                    ec->host->spill_request == NULL ? 262144U : 65536U;
                st = base_scan_stream_open(ec, &rel_l, &lstream);
                if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                    uint8_t has_row = 0;
                    while (1) {
                        st = base_scan_stream_next(&lstream, &has_row);
                        if (st != PRDB_SDK_SQL_DISPATCH_OK || !has_row) break;
                        if (left_build.row_count >= build_row_limit ||
                            !mat_table_append_row(&left_build, lstream.cells,
                                                  NULL)) {
                            fell_back_to_spill = 1;
                            break;
                        }
                    }
                    base_scan_stream_close(&lstream);
                }

                if (st == PRDB_SDK_SQL_DISPATCH_OK && !fell_back_to_spill) {
                    uint32_t nbuckets = 16;
                    while (nbuckets < left_build.row_count * 2) nbuckets *= 2;
                    uint32_t *buckets =
                        (uint32_t *)malloc(nbuckets * sizeof(uint32_t));
                    uint32_t *next_idx = (uint32_t *)malloc(
                        (left_build.row_count == 0 ? 1 : left_build.row_count) *
                        sizeof(uint32_t));
                    prdb_sql_owned_val *lkeys = (prdb_sql_owned_val *)calloc(
                        left_build.row_count == 0 ? 1 : left_build.row_count,
                        sizeof(prdb_sql_owned_val));
                    if (buckets == NULL || next_idx == NULL || lkeys == NULL) {
                        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                    } else {
                        memset(buckets, 0xff, nbuckets * sizeof(uint32_t));
                        prdb_sql_eval_row_set lrctx = {
                            jeval_scopes, 1 + outer_scope_count, ec->params,
                            ec->param_count, ec->param_meta, NULL, 0,
                            eval_subquery_cb, &sub_rt};
                        for (uint32_t l = 0; l < left_build.row_count; ++l) {
                            if (join_left_cols > 0) {
                                memcpy(jcombined, left_build.rows[l].cells,
                                       join_left_cols *
                                           sizeof(prdb_sdk_value_v1));
                            }
                            if (prdb_sql_eval_expr_v1(join_eq_left, &lrctx,
                                                      &lkeys[l]) ==
                                    PRDB_SDK_SQL_EVAL_OK &&
                                lkeys[l].val.state ==
                                    PRDB_SDK_VALUE_STATE_VALUE) {
                                uint64_t h = hash_value(
                                    &lkeys[l].val, join_eq_left->bound_scale);
                                uint32_t b = (uint32_t)(h & (nbuckets - 1));
                                next_idx[l] = buckets[b];
                                buckets[b] = l;
                            } else {
                                next_idx[l] = UINT32_MAX;
                            }
                        }
                        uint8_t cscale = join_eq_left->bound_scale >
                                                 join_eq_right->bound_scale
                                             ? join_eq_left->bound_scale
                                             : join_eq_right->bound_scale;
                        mem_join_probe_ctx mctx = {
                            ec, &left_build, join_right_cols, from_t.col_count,
                            jcombined, jeval_scopes, outer_scope_count,
                            join_eq_left, join_eq_right,
                            sel->from->u.join.on_cond, &sub_rt, buckets,
                            next_idx, lkeys, nbuckets, cscale,
                            stream_select_consume_row, &sctx};
                        st = stream_base_relation(ec, &rel_r, NULL,
                                                  mem_join_probe_row_cb, &mctx);
                        for (uint32_t l = 0; l < left_build.row_count; ++l)
                            prdb_sql_owned_val_free(&lkeys[l]);
                    }
                    free(buckets);
                    free(next_idx);
                    free(lkeys);
                    left_build.cols = NULL;
                    mat_table_free(&left_build);
                } else {
                    left_build.cols = NULL;
                    mat_table_free(&left_build);
                    if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                        spill_join_side_ctx lside = {.side = 0};
                        spill_join_side_ctx rside = {.side = 1};
                        st = base_scan_stream_open(ec, &rel_l, &lside.stream);
                        if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                            st = base_scan_stream_open(ec, &rel_r,
                                                       &rside.stream);
                            if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                                spill_join_exec_ctx jctx = {
                                    ec, join_left_cols, join_right_cols,
                                    from_t.col_count, jcombined, jeval_scopes,
                                    outer_scope_count, join_eq_left,
                                    join_eq_right, sel->from->u.join.on_cond,
                                    &sub_rt, stream_select_consume_row, &sctx,
                                    PRDB_SDK_SQL_DISPATCH_OK, 0};
                                int32_t jst = prdb_sdk_sql_spill_hash_join_v1(
                                    ec->host,
                                    PRDB_SDK_SQL_SPILL_JOIN_MAX_RECORD_BYTES,
                                    spill_join_source_cb, &lside,
                                    spill_join_source_cb, &rside,
                                    spill_join_hash_cb, &jctx,
                                    spill_join_equal_cb, &jctx,
                                    spill_join_output_cb, &jctx,
                                    spill_join_cancel_cb, &jctx);
                                if (jst != PRDB_SDK_SQL_SPILL_JOIN_OK) {
                                    if (lside.error_status != 0)
                                        st = lside.error_status;
                                    else if (rside.error_status != 0)
                                        st = rside.error_status;
                                    else if (jctx.error_status != 0)
                                        st = jctx.error_status;
                                    else
                                        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                                }
                                base_scan_stream_close(&rside.stream);
                            }
                            base_scan_stream_close(&lside.stream);
                        }
                    }
                }
                free(jcombined);
                free(jeval_scopes);
            }
            }
        }
        free(opt_plan);
        free(opt_resp_buf);

        if (st == PRDB_SDK_SQL_DISPATCH_OK && is_grouped) {
            if (sctx.g_cnt == 0 && sel->group_by_count == 0) {
                sctx.groups = (stream_group_entry *)calloc(
                    1, sizeof(stream_group_entry));
                if (sctx.groups != NULL) {
                    sctx.groups[0].accs = (stream_agg_acc *)calloc(
                        aggs.count == 0 ? 1 : aggs.count,
                        sizeof(stream_agg_acc));
                    sctx.g_cnt = 1;
                } else {
                    st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                }
            }
            prdb_sdk_value_v1 *agg_vals = (prdb_sdk_value_v1 *)calloc(
                aggs.count == 0 ? 1 : aggs.count, sizeof(prdb_sdk_value_v1));
            prdb_sql_owned_val *agg_ovals = (prdb_sql_owned_val *)calloc(
                aggs.count == 0 ? 1 : aggs.count, sizeof(prdb_sql_owned_val));
            if (agg_vals == NULL || agg_ovals == NULL) {
                st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            }
            for (uint32_t g = 0; g < sctx.g_cnt && st == PRDB_SDK_SQL_DISPATCH_OK;
                 ++g) {
                stream_group_entry *ge = &sctx.groups[g];
                for (uint32_t a = 0; a < aggs.count; ++a) {
                    prdb_sql_expr *ae = aggs.aggs[a];
                    uint32_t ak = ae->u.agg.agg_kind;
                    stream_agg_acc *acc = &ge->accs[a];
                    if (ak == PRDB_SDK_SQL_AGGREGATE_COUNT_STAR ||
                        ak == PRDB_SDK_SQL_AGGREGATE_COUNT_COLUMN) {
                        int64_t cnt = (int64_t)acc->count;
                        for (int k = 0; k < 8; ++k)
                            agg_ovals[a].inline_buf[k] =
                                (uint8_t)((uint64_t)cnt >> (56 - k * 8));
                        agg_ovals[a].val = (prdb_sdk_value_v1){
                            sizeof(prdb_sdk_value_v1),
                            PRDB_SDK_VALUE_ABI_V1_VERSION,
                            PRDB_SDK_VALUE_STATE_VALUE,
                            PRDB_SDK_VALUE_TYPE_BIGINT,
                            agg_ovals[a].inline_buf, 8};
                    } else if (acc->count == 0) {
                        agg_ovals[a].val = (prdb_sdk_value_v1){
                            sizeof(prdb_sdk_value_v1),
                            PRDB_SDK_VALUE_ABI_V1_VERSION,
                            PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
                    } else if (ak == PRDB_SDK_SQL_AGGREGATE_MIN ||
                               ak == PRDB_SDK_SQL_AGGREGATE_MAX) {
                        agg_ovals[a] = acc->best;
                        acc->best.heap_buf = NULL;
                        if (agg_ovals[a].val.data == acc->best.inline_buf)
                            agg_ovals[a].val.data = agg_ovals[a].inline_buf;
                        acc->has_best = 0;
                    } else {
                        uint32_t at = ae->u.agg.arg->bound_type;
                        uint8_t as = ae->u.agg.arg->bound_scale;
                        if (at != PRDB_SDK_VALUE_TYPE_DECIMAL) {
                            if (ak == PRDB_SDK_SQL_AGGREGATE_SUM) {
                                for (int k = 0; k < 8; ++k)
                                    agg_ovals[a].inline_buf[k] =
                                        (uint8_t)((uint64_t)acc->int_sum >>
                                                  (56 - k * 8));
                                agg_ovals[a].val = (prdb_sdk_value_v1){
                                    sizeof(prdb_sdk_value_v1),
                                    PRDB_SDK_VALUE_ABI_V1_VERSION,
                                    PRDB_SDK_VALUE_STATE_VALUE,
                                    PRDB_SDK_VALUE_TYPE_BIGINT,
                                    agg_ovals[a].inline_buf, 8};
                            } else {
                                uint8_t *b = agg_ovals[a].inline_buf;
                                be128_from_i64(acc->int_sum, b);
                                be128_mul_u32_signed(b, 1000000U);
                                be128_div_u32_signed(b, (uint32_t)acc->count);
                                agg_ovals[a].val = (prdb_sdk_value_v1){
                                    sizeof(prdb_sdk_value_v1),
                                    PRDB_SDK_VALUE_ABI_V1_VERSION,
                                    PRDB_SDK_VALUE_STATE_VALUE,
                                    PRDB_SDK_VALUE_TYPE_DECIMAL, b, 16};
                            }
                        } else {
                            if (ak == PRDB_SDK_SQL_AGGREGATE_SUM) {
                                uint8_t *b = agg_ovals[a].inline_buf;
                                memcpy(b, acc->dec_sum, 16);
                                agg_ovals[a].val = (prdb_sdk_value_v1){
                                    sizeof(prdb_sdk_value_v1),
                                    PRDB_SDK_VALUE_ABI_V1_VERSION,
                                    PRDB_SDK_VALUE_STATE_VALUE,
                                    PRDB_SDK_VALUE_TYPE_DECIMAL, b, 16};
                            } else {
                                uint8_t rscale = ae->bound_scale;
                                uint8_t *b = agg_ovals[a].inline_buf;
                                memcpy(b, acc->dec_sum, 16);
                                for (uint8_t s = as; s < rscale; ++s)
                                    be128_mul_u32_signed(b, 10U);
                                be128_div_u32_signed(b, (uint32_t)acc->count);
                                agg_ovals[a].val = (prdb_sdk_value_v1){
                                    sizeof(prdb_sdk_value_v1),
                                    PRDB_SDK_VALUE_ABI_V1_VERSION,
                                    PRDB_SDK_VALUE_STATE_VALUE,
                                    PRDB_SDK_VALUE_TYPE_DECIMAL, b, 16};
                            }
                        }
                    }
                    agg_vals[a] = agg_ovals[a].val;
                }
                eval_scopes[0] = (prdb_sql_eval_scope){
                    from_t.cols, ge->rep_cells,
                    ge->rep_cells != NULL ? from_t.col_count : 0};
                prdb_sql_eval_row_set rctx = {
                    eval_scopes, 1 + outer_scope_count, ec->params,
                    ec->param_count, ec->param_meta, agg_vals, aggs.count,
                    eval_subquery_cb, &sub_rt};
                if (sel->having_expr != NULL) {
                    uint32_t htruth = 0;
                    if (prdb_sql_eval_truth_v1(sel->having_expr, &rctx,
                                               &htruth) !=
                        PRDB_SDK_SQL_EVAL_OK) {
                        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                        for (uint32_t a = 0; a < aggs.count; ++a)
                            prdb_sql_owned_val_free(&agg_ovals[a]);
                        break;
                    }
                    if (htruth != PRDB_SDK_SQL_TRUTH_TRUE) {
                        for (uint32_t a = 0; a < aggs.count; ++a)
                            prdb_sql_owned_val_free(&agg_ovals[a]);
                        continue;
                    }
                }
                for (uint32_t p = 0; p < proj_cnt; ++p) {
                    if (prdb_sql_eval_expr_v1(proj[p].expr, &rctx,
                                              &povals[p]) !=
                        PRDB_SDK_SQL_EVAL_OK) {
                        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                        break;
                    }
                    pvals[p] = povals[p].val;
                }
                if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                    mat_table_append_row(&pre_sort_t, pvals, NULL);
                    if (sel->order_by_count > 0) {
                        if (pre_sort_t.row_count > sort_cap) {
                            uint32_t ncap =
                                sort_cap == 0 ? 64 : sort_cap * 2;
                            sort_items = (sort_row_item *)realloc(
                                sort_items, ncap * sizeof(sort_row_item));
                            sort_cap = ncap;
                        }
                        sort_row_item *si =
                            &sort_items[pre_sort_t.row_count - 1];
                        si->row_idx = pre_sort_t.row_count - 1;
                        si->keys = (prdb_sql_owned_val *)calloc(
                            sel->order_by_count, sizeof(prdb_sql_owned_val));
                        for (uint32_t k = 0; k < sel->order_by_count; ++k) {
                            prdb_sql_eval_expr_v1(sel->order_by[k].expr, &rctx,
                                                  &si->keys[k]);
                        }
                    }
                }
                for (uint32_t p = 0; p < proj_cnt; ++p)
                    prdb_sql_owned_val_free(&povals[p]);
                for (uint32_t a = 0; a < aggs.count; ++a)
                    prdb_sql_owned_val_free(&agg_ovals[a]);
            }
            free(agg_vals);
            free(agg_ovals);
        }

        for (uint32_t g = 0; g < sctx.g_cnt; ++g) {
            for (uint32_t k = 0; k < sel->group_by_count; ++k)
                prdb_sql_owned_val_free(&sctx.groups[g].gkeys[k]);
            free(sctx.groups[g].gkeys);
            for (uint32_t a = 0; a < aggs.count; ++a) {
                if (sctx.groups[g].accs[a].has_best)
                    prdb_sql_owned_val_free(&sctx.groups[g].accs[a].best);
            }
            free(sctx.groups[g].accs);
        }
        prdb_sql_arena_free(&sctx.rep_arena);
        free(sctx.groups);
        free(sctx.ht);
        free(sctx.next_g);
        free(pvals);
        free(povals);
    } else if (!is_grouped) {
        prdb_sdk_value_v1 *pvals = (prdb_sdk_value_v1 *)calloc(
            proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sdk_value_v1));
        prdb_sql_owned_val *povals = (prdb_sql_owned_val *)calloc(
            proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sql_owned_val));
        if (pvals == NULL || povals == NULL) {
            free(pvals); free(povals);
            mat_table_free(&pre_sort_t);
            st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            goto cleanup_eval;
        }
        for (uint32_t i = 0; i < filtered_cnt; ++i) {
            uint32_t r = filtered_rows[i];
            eval_scopes[0] = (prdb_sql_eval_scope){
                from_t.cols, from_t.rows[r].cells, from_t.col_count};
            prdb_sql_eval_row_set rctx = {
                eval_scopes, 1 + outer_scope_count, ec->params, ec->param_count,
                ec->param_meta, NULL, 0, eval_subquery_cb, &sub_rt};
            for (uint32_t p = 0; p < proj_cnt; ++p) {
                if (prdb_sql_eval_expr_v1(proj[p].expr, &rctx, &povals[p]) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    for (uint32_t k = 0; k <= p; ++k)
                        prdb_sql_owned_val_free(&povals[k]);
                    free(pvals); free(povals);
                    mat_table_free(&pre_sort_t);
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    goto cleanup_eval;
                }
                pvals[p] = povals[p].val;
                if (pvals[p].state == PRDB_SDK_VALUE_STATE_VALUE &&
                    out_table->cols[p].type_code != pvals[p].type_code) {
                    out_table->cols[p].type_code = pvals[p].type_code;
                }
            }
            mat_table_append_row(&pre_sort_t, pvals, NULL);
            for (uint32_t p = 0; p < proj_cnt; ++p)
                prdb_sql_owned_val_free(&povals[p]);

            if (sel->order_by_count > 0) {
                if (pre_sort_t.row_count > sort_cap) {
                    uint32_t ncap = sort_cap == 0 ? 64 : sort_cap * 2;
                    sort_row_item *ns = (sort_row_item *)realloc(
                        sort_items, ncap * sizeof(sort_row_item));
                    if (ns == NULL) {
                        free(pvals); free(povals);
                        mat_table_free(&pre_sort_t);
                        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                        goto cleanup_eval;
                    }
                    sort_items = ns;
                    sort_cap = ncap;
                }
                sort_row_item *si = &sort_items[pre_sort_t.row_count - 1];
                si->row_idx = pre_sort_t.row_count - 1;
                si->keys = (prdb_sql_owned_val *)calloc(
                    sel->order_by_count, sizeof(prdb_sql_owned_val));
                for (uint32_t k = 0; k < sel->order_by_count; ++k) {
                    prdb_sql_eval_expr_v1(sel->order_by[k].expr, &rctx,
                                          &si->keys[k]);
                }
            }
        }
        free(pvals);
        free(povals);
    } else {
        /* Grouped / Aggregate execution */
        typedef struct group_bucket {
            prdb_sql_owned_val *gkeys;
            uint32_t *row_indices;
            uint32_t row_cnt;
            uint32_t row_cap;
            uint64_t hash;
        } group_bucket;

        uint32_t gb_cnt = sel->group_by_count;
        uint32_t g_cnt = 0, g_cap = 0, nbuckets = 16;
        group_bucket *groups = NULL;
        uint32_t *ht = (uint32_t *)malloc(nbuckets * sizeof(uint32_t));
        uint32_t *next_g = NULL;
        if (ht == NULL) {
            mat_table_free(&pre_sort_t);
            st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            goto cleanup_eval;
        }
        memset(ht, 0xff, nbuckets * sizeof(uint32_t));

        for (uint32_t i = 0; i < filtered_cnt; ++i) {
            uint32_t r = filtered_rows[i];
            eval_scopes[0] = (prdb_sql_eval_scope){
                from_t.cols, from_t.rows[r].cells, from_t.col_count};
            prdb_sql_eval_row_set rctx = {
                eval_scopes, 1 + outer_scope_count, ec->params, ec->param_count,
                ec->param_meta, NULL, 0, eval_subquery_cb, &sub_rt};
            prdb_sql_owned_val *gkeys =
                gb_cnt == 0 ? NULL
                            : (prdb_sql_owned_val *)calloc(
                                  gb_cnt, sizeof(prdb_sql_owned_val));
            uint64_t h = 0;
            for (uint32_t g = 0; g < gb_cnt; ++g) {
                if (prdb_sql_eval_expr_v1(sel->group_by[g], &rctx, &gkeys[g]) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    for (uint32_t k = 0; k <= g; ++k)
                        prdb_sql_owned_val_free(&gkeys[k]);
                    free(gkeys);
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                h ^= hash_value(&gkeys[g].val, sel->group_by[g]->bound_scale) +
                     0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            }
            if (st != PRDB_SDK_SQL_DISPATCH_OK) {
                free(ht); free(next_g); free(groups);
                mat_table_free(&pre_sort_t);
                goto cleanup_eval;
            }
            uint32_t b = (uint32_t)(h & (nbuckets - 1));
            uint32_t found_g = UINT32_MAX;
            for (uint32_t g = ht[b]; g != UINT32_MAX; g = next_g[g]) {
                if (groups[g].hash != h) continue;
                int eq = 1;
                for (uint32_t k = 0; k < gb_cnt; ++k) {
                    if (!values_equal_for_key(
                            &gkeys[k].val, &groups[g].gkeys[k].val,
                            sel->group_by[k]->bound_scale, 1)) {
                        eq = 0;
                        break;
                    }
                }
                if (eq) { found_g = g; break; }
            }
            if (found_g != UINT32_MAX) {
                for (uint32_t k = 0; k < gb_cnt; ++k)
                    prdb_sql_owned_val_free(&gkeys[k]);
                free(gkeys);
            } else {
                if (g_cnt == g_cap) {
                    uint32_t ncap = g_cap == 0 ? 16 : g_cap * 2;
                    groups = (group_bucket *)realloc(
                        groups, ncap * sizeof(group_bucket));
                    next_g = (uint32_t *)realloc(next_g, ncap * sizeof(uint32_t));
                    g_cap = ncap;
                    if (g_cnt * 2 >= nbuckets) {
                        nbuckets *= 2;
                        ht = (uint32_t *)realloc(ht, nbuckets * sizeof(uint32_t));
                        memset(ht, 0xff, nbuckets * sizeof(uint32_t));
                        for (uint32_t k = 0; k < g_cnt; ++k) {
                            uint32_t kb = (uint32_t)(groups[k].hash & (nbuckets - 1));
                            next_g[k] = ht[kb];
                            ht[kb] = k;
                        }
                        b = (uint32_t)(h & (nbuckets - 1));
                    }
                }
                found_g = g_cnt++;
                groups[found_g] = (group_bucket){gkeys, NULL, 0, 0, h};
                next_g[found_g] = ht[b];
                ht[b] = found_g;
            }
            group_bucket *gb = &groups[found_g];
            if (gb->row_cnt == gb->row_cap) {
                uint32_t nrc = gb->row_cap == 0 ? 16 : gb->row_cap * 2;
                gb->row_indices = (uint32_t *)realloc(
                    gb->row_indices, nrc * sizeof(uint32_t));
                gb->row_cap = nrc;
            }
            gb->row_indices[gb->row_cnt++] = r;
        }
        /* Scalar aggregate on 0 input rows produces 1 empty group */
        if (g_cnt == 0 && gb_cnt == 0) {
            groups = (group_bucket *)calloc(1, sizeof(group_bucket));
            g_cnt = 1;
        }

        prdb_sdk_value_v1 *agg_vals = (prdb_sdk_value_v1 *)calloc(
            aggs.count == 0 ? 1 : aggs.count, sizeof(prdb_sdk_value_v1));
        prdb_sql_owned_val *agg_ovals = (prdb_sql_owned_val *)calloc(
            aggs.count == 0 ? 1 : aggs.count, sizeof(prdb_sql_owned_val));
        prdb_sdk_value_v1 *pvals = (prdb_sdk_value_v1 *)calloc(
            proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sdk_value_v1));
        prdb_sql_owned_val *povals = (prdb_sql_owned_val *)calloc(
            proj_cnt == 0 ? 1 : proj_cnt, sizeof(prdb_sql_owned_val));

        for (uint32_t g = 0; g < g_cnt; ++g) {
            group_bucket *gb = &groups[g];
            /* Compute each aggregate for this group */
            for (uint32_t a = 0; a < aggs.count; ++a) {
                prdb_sql_expr *ae = aggs.aggs[a];
                uint32_t ak = ae->u.agg.agg_kind;
                if (ak == PRDB_SDK_SQL_AGGREGATE_COUNT_STAR) {
                    int64_t cnt = (int64_t)gb->row_cnt;
                    agg_ovals[a].inline_buf[0] = (uint8_t)((uint64_t)cnt >> 56);
                    for (int k = 0; k < 8; ++k)
                        agg_ovals[a].inline_buf[k] =
                            (uint8_t)((uint64_t)cnt >> (56 - k * 8));
                    agg_ovals[a].val = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_VALUE, PRDB_SDK_VALUE_TYPE_BIGINT,
                        agg_ovals[a].inline_buf, 8};
                    agg_vals[a] = agg_ovals[a].val;
                    continue;
                }
                /* Evaluate argument across group rows */
                prdb_sql_owned_val *vals = (prdb_sql_owned_val *)calloc(
                    gb->row_cnt == 0 ? 1 : gb->row_cnt,
                    sizeof(prdb_sql_owned_val));
                uint32_t non_null = 0;
                for (uint32_t i = 0; i < gb->row_cnt; ++i) {
                    uint32_t r = gb->row_indices[i];
                    eval_scopes[0] = (prdb_sql_eval_scope){
                        from_t.cols, from_t.rows[r].cells, from_t.col_count};
                    prdb_sql_eval_row_set rctx = {
                        eval_scopes, 1 + outer_scope_count, ec->params,
                        ec->param_count, ec->param_meta, NULL, 0,
                        eval_subquery_cb, &sub_rt};
                    prdb_sql_owned_val *v = &vals[non_null];
                    memset(v, 0, sizeof(*v));
                    if (prdb_sql_eval_expr_v1(ae->u.agg.arg, &rctx, v) !=
                        PRDB_SDK_SQL_EVAL_OK) {
                        prdb_sql_owned_val_free(v);
                        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                        break;
                    }
                    if (v->val.state == PRDB_SDK_VALUE_STATE_NULL) {
                        prdb_sql_owned_val_free(v);
                        continue;
                    }
                    if (ae->u.agg.distinct) {
                        int dup = 0;
                        uint8_t sc = ae->u.agg.arg->bound_scale;
                        for (uint32_t k = 0; k < non_null; ++k) {
                            if (values_equal_for_key(&v->val, &vals[k].val, sc,
                                                     0)) {
                                dup = 1;
                                break;
                            }
                        }
                        if (dup) {
                            prdb_sql_owned_val_free(v);
                            continue;
                        }
                    }
                    ++non_null;
                }
                if (st != PRDB_SDK_SQL_DISPATCH_OK) {
                    for (uint32_t k = 0; k < non_null; ++k)
                        prdb_sql_owned_val_free(&vals[k]);
                    free(vals);
                    break;
                }
                if (ak == PRDB_SDK_SQL_AGGREGATE_COUNT_COLUMN) {
                    int64_t cnt = (int64_t)non_null;
                    for (int k = 0; k < 8; ++k)
                        agg_ovals[a].inline_buf[k] =
                            (uint8_t)((uint64_t)cnt >> (56 - k * 8));
                    agg_ovals[a].val = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_VALUE, PRDB_SDK_VALUE_TYPE_BIGINT,
                        agg_ovals[a].inline_buf, 8};
                } else if (non_null == 0) {
                    agg_ovals[a].val = (prdb_sdk_value_v1){
                        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
                        PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
                } else if (ak == PRDB_SDK_SQL_AGGREGATE_MIN ||
                           ak == PRDB_SDK_SQL_AGGREGATE_MAX) {
                    uint32_t best = 0;
                    uint8_t sc = ae->u.agg.arg->bound_scale;
                    uint32_t cmp_op = ak == PRDB_SDK_SQL_AGGREGATE_MIN
                                          ? PRDB_SDK_SQL_COMPARE_LESS
                                          : PRDB_SDK_SQL_COMPARE_GREATER;
                    for (uint32_t k = 1; k < non_null; ++k) {
                        uint32_t tr = 0;
                        prdb_sdk_sql_compare_v1(&vals[k].val, &vals[best].val,
                                                cmp_op, sc, sc, &tr);
                        if (tr == PRDB_SDK_SQL_TRUTH_TRUE) best = k;
                    }
                    agg_ovals[a] = vals[best];
                    vals[best].heap_buf = NULL;
                    if (agg_ovals[a].val.data == vals[best].inline_buf)
                        agg_ovals[a].val.data = agg_ovals[a].inline_buf;
                } else {
                    /* SUM or AVG: accumulate in chunks of 128 or direct */
                    uint32_t at = ae->u.agg.arg->bound_type;
                    uint8_t as = ae->u.agg.arg->bound_scale;
                    if (at != PRDB_SDK_VALUE_TYPE_DECIMAL) {
                        int64_t sum = 0;
                        for (uint32_t k = 0; k < non_null; ++k) {
                            int64_t iv = 0;
                            if (vals[k].val.type_code ==
                                PRDB_SDK_VALUE_TYPE_SMALLINT) {
                                int16_t x = 0;
                                prdb_sdk_value_get_smallint_v1(&vals[k].val, &x);
                                iv = x;
                            } else if (vals[k].val.type_code ==
                                       PRDB_SDK_VALUE_TYPE_INTEGER) {
                                int32_t x = 0;
                                prdb_sdk_value_get_integer_v1(&vals[k].val, &x);
                                iv = x;
                            } else {
                                prdb_sdk_value_get_bigint_v1(&vals[k].val, &iv);
                            }
                            sum += iv;
                        }
                        if (ak == PRDB_SDK_SQL_AGGREGATE_SUM) {
                            for (int k = 0; k < 8; ++k)
                                agg_ovals[a].inline_buf[k] =
                                    (uint8_t)((uint64_t)sum >> (56 - k * 8));
                            agg_ovals[a].val = (prdb_sdk_value_v1){
                                sizeof(prdb_sdk_value_v1),
                                PRDB_SDK_VALUE_ABI_V1_VERSION,
                                PRDB_SDK_VALUE_STATE_VALUE,
                                PRDB_SDK_VALUE_TYPE_BIGINT,
                                agg_ovals[a].inline_buf, 8};
                        } else {
                            /* AVG of int -> DECIMAL(38,6): (sum * 10^6) / non_null */
                            uint8_t *b = agg_ovals[a].inline_buf;
                            be128_from_i64(sum, b);
                            be128_mul_u32_signed(b, 1000000U);
                            be128_div_u32_signed(b, non_null);
                            agg_ovals[a].val = (prdb_sdk_value_v1){
                                sizeof(prdb_sdk_value_v1),
                                PRDB_SDK_VALUE_ABI_V1_VERSION,
                                PRDB_SDK_VALUE_STATE_VALUE,
                                PRDB_SDK_VALUE_TYPE_DECIMAL, b, 16};
                        }
                    } else {
                        uint8_t sum[16] = {0};
                        for (uint32_t k = 0; k < non_null; ++k) {
                            be128_add(sum, vals[k].val.data);
                        }
                        if (ak == PRDB_SDK_SQL_AGGREGATE_SUM) {
                            uint8_t *b = agg_ovals[a].inline_buf;
                            memcpy(b, sum, 16);
                            agg_ovals[a].val = (prdb_sdk_value_v1){
                                sizeof(prdb_sdk_value_v1),
                                PRDB_SDK_VALUE_ABI_V1_VERSION,
                                PRDB_SDK_VALUE_STATE_VALUE,
                                PRDB_SDK_VALUE_TYPE_DECIMAL, b, 16};
                        } else {
                            uint8_t rscale = ae->bound_scale;
                            uint8_t *b = agg_ovals[a].inline_buf;
                            memcpy(b, sum, 16);
                            for (uint8_t s = as; s < rscale; ++s)
                                be128_mul_u32_signed(b, 10U);
                            be128_div_u32_signed(b, non_null);
                            agg_ovals[a].val = (prdb_sdk_value_v1){
                                sizeof(prdb_sdk_value_v1),
                                PRDB_SDK_VALUE_ABI_V1_VERSION,
                                PRDB_SDK_VALUE_STATE_VALUE,
                                PRDB_SDK_VALUE_TYPE_DECIMAL, b, 16};
                        }
                    }
                }
                for (uint32_t k = 0; k < non_null; ++k)
                    prdb_sql_owned_val_free(&vals[k]);
                free(vals);
                agg_vals[a] = agg_ovals[a].val;
            }
            if (st != PRDB_SDK_SQL_DISPATCH_OK) break;

            uint32_t rep_r = gb->row_cnt > 0 ? gb->row_indices[0] : 0;
            eval_scopes[0] = (prdb_sql_eval_scope){
                from_t.cols,
                gb->row_cnt > 0 ? from_t.rows[rep_r].cells : NULL,
                gb->row_cnt > 0 ? from_t.col_count : 0};
            prdb_sql_eval_row_set rctx = {
                eval_scopes, 1 + outer_scope_count, ec->params, ec->param_count,
                ec->param_meta, agg_vals, aggs.count, eval_subquery_cb, &sub_rt};

            if (sel->having_expr != NULL) {
                uint32_t htruth = 0;
                if (prdb_sql_eval_truth_v1(sel->having_expr, &rctx, &htruth) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                if (htruth != PRDB_SDK_SQL_TRUTH_TRUE) {
                    for (uint32_t a = 0; a < aggs.count; ++a)
                        prdb_sql_owned_val_free(&agg_ovals[a]);
                    continue;
                }
            }
            for (uint32_t p = 0; p < proj_cnt; ++p) {
                if (prdb_sql_eval_expr_v1(proj[p].expr, &rctx, &povals[p]) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                pvals[p] = povals[p].val;
            }
            if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                mat_table_append_row(&pre_sort_t, pvals, NULL);
                if (sel->order_by_count > 0) {
                    if (pre_sort_t.row_count > sort_cap) {
                        uint32_t ncap = sort_cap == 0 ? 64 : sort_cap * 2;
                        sort_items = (sort_row_item *)realloc(
                            sort_items, ncap * sizeof(sort_row_item));
                        sort_cap = ncap;
                    }
                    sort_row_item *si = &sort_items[pre_sort_t.row_count - 1];
                    si->row_idx = pre_sort_t.row_count - 1;
                    si->keys = (prdb_sql_owned_val *)calloc(
                        sel->order_by_count, sizeof(prdb_sql_owned_val));
                    for (uint32_t k = 0; k < sel->order_by_count; ++k) {
                        prdb_sql_eval_expr_v1(sel->order_by[k].expr, &rctx,
                                              &si->keys[k]);
                    }
                }
            }
            for (uint32_t p = 0; p < proj_cnt; ++p)
                prdb_sql_owned_val_free(&povals[p]);
            for (uint32_t a = 0; a < aggs.count; ++a)
                prdb_sql_owned_val_free(&agg_ovals[a]);
            if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
        }
        for (uint32_t g = 0; g < g_cnt; ++g) {
            for (uint32_t k = 0; k < gb_cnt; ++k)
                prdb_sql_owned_val_free(&groups[g].gkeys[k]);
            free(groups[g].gkeys);
            free(groups[g].row_indices);
        }
        free(groups);
        free(ht);
        free(next_g);
        free(agg_vals);
        free(agg_ovals);
        free(pvals);
        free(povals);
    }

    if (st == PRDB_SDK_SQL_DISPATCH_OK &&
        !(use_stream && !is_grouped && !sel->distinct &&
          sel->order_by_count == 0)) {
        uint64_t start_row = sel->has_offset ? sel->offset : 0;
        uint64_t end_row = pre_sort_t.row_count;
        if (sel->has_limit && start_row + sel->limit < end_row) {
            end_row = start_row + sel->limit;
        }
        if (sel->order_by_count > 0 && pre_sort_t.row_count > 1) {
            g_sort_specs = sel->order_by;
            g_sort_spec_count = sel->order_by_count;
            qsort(sort_items, pre_sort_t.row_count, sizeof(sort_row_item),
                  cmp_sort_items);
        }
        for (uint64_t i = start_row; i < end_row; ++i) {
            uint32_t r = sel->order_by_count > 0 ? sort_items[i].row_idx
                                                 : (uint32_t)i;
            if (sel->distinct) {
                int dup = 0;
                for (uint32_t prev = 0; prev < out_table->row_count; ++prev) {
                    int all_eq = 1;
                    for (uint32_t c = 0; c < proj_cnt; ++c) {
                        if (!values_equal_for_key(
                                &pre_sort_t.rows[r].cells[c],
                                &out_table->rows[prev].cells[c],
                                out_table->cols[c].decimal_scale, 1)) {
                            all_eq = 0;
                            break;
                        }
                    }
                    if (all_eq) { dup = 1; break; }
                }
                if (dup) continue;
            }
            mat_table_append_row(out_table, pre_sort_t.rows[r].cells, NULL);
        }
    }

    if (sort_items != NULL) {
        for (uint32_t i = 0; i < pre_sort_t.row_count; ++i) {
            for (uint32_t k = 0; k < sel->order_by_count; ++k)
                prdb_sql_owned_val_free(&sort_items[i].keys[k]);
            free(sort_items[i].keys);
        }
        free(sort_items);
    }
    mat_table_free(&pre_sort_t);

cleanup_eval:
    for (uint32_t i = 0; i < sub_rt.cache_count; ++i)
        mat_table_free(&sub_rt.cache[i].result);
    free(sub_rt.cache);
    free(filtered_rows);
    free(eval_scopes);
cleanup_bind:
    free(bscopes);
    free(aggs.aggs);
    free(proj);
    mat_table_free(&from_t);
    free(slices);
cleanup_ctes:
    while (ec->cte_count > saved_cte_count) {
        --ec->cte_count;
        mat_table_free(&ec->ctes[ec->cte_count].data);
    }
    return st;
}

/* --- DML Execution (INSERT / UPDATE / DELETE) --- */

static int32_t eval_to_storage_val(const prdb_sql_expr *expr,
                                   const prdb_sql_eval_row_set *ctx,
                                   uint32_t target_type, uint8_t target_prec,
                                   uint8_t target_scale,
                                   prdb_sql_owned_val *out) {
    int32_t st = prdb_sql_eval_expr_v1(expr, ctx, out);
    if (st != PRDB_SDK_SQL_EVAL_OK) return st;
    if (out->val.state == PRDB_SDK_VALUE_STATE_NULL) return PRDB_SDK_SQL_EVAL_OK;
    /* Coerce integer literal/expr to target int or decimal if compatible */
    if ((target_type == PRDB_SDK_VALUE_TYPE_SMALLINT ||
         target_type == PRDB_SDK_VALUE_TYPE_INTEGER ||
         target_type == PRDB_SDK_VALUE_TYPE_BIGINT) &&
        (out->val.type_code == PRDB_SDK_VALUE_TYPE_SMALLINT ||
         out->val.type_code == PRDB_SDK_VALUE_TYPE_INTEGER ||
         out->val.type_code == PRDB_SDK_VALUE_TYPE_BIGINT)) {
        int64_t iv = 0;
        if (out->val.type_code == PRDB_SDK_VALUE_TYPE_SMALLINT) {
            int16_t x = 0; prdb_sdk_value_get_smallint_v1(&out->val, &x); iv = x;
        } else if (out->val.type_code == PRDB_SDK_VALUE_TYPE_INTEGER) {
            int32_t x = 0; prdb_sdk_value_get_integer_v1(&out->val, &x); iv = x;
        } else {
            prdb_sdk_value_get_bigint_v1(&out->val, &iv);
        }
        prdb_sql_owned_val_free(out);
        if (target_type == PRDB_SDK_VALUE_TYPE_SMALLINT) {
            if (iv < INT16_MIN || iv > INT16_MAX)
                return PRDB_SDK_SQL_EVAL_NUMERIC_OVERFLOW;
            uint16_t u = (uint16_t)(int16_t)iv;
            out->inline_buf[0] = (uint8_t)(u >> 8);
            out->inline_buf[1] = (uint8_t)(u & 0xff);
            out->val = (prdb_sdk_value_v1){sizeof(prdb_sdk_value_v1),
                                           PRDB_SDK_VALUE_ABI_V1_VERSION,
                                           PRDB_SDK_VALUE_STATE_VALUE,
                                           target_type, out->inline_buf, 2};
        } else if (target_type == PRDB_SDK_VALUE_TYPE_INTEGER) {
            if (iv < INT32_MIN || iv > INT32_MAX)
                return PRDB_SDK_SQL_EVAL_NUMERIC_OVERFLOW;
            uint32_t u = (uint32_t)(int32_t)iv;
            out->inline_buf[0] = (uint8_t)(u >> 24);
            out->inline_buf[1] = (uint8_t)(u >> 16);
            out->inline_buf[2] = (uint8_t)(u >> 8);
            out->inline_buf[3] = (uint8_t)(u & 0xff);
            out->val = (prdb_sdk_value_v1){sizeof(prdb_sdk_value_v1),
                                           PRDB_SDK_VALUE_ABI_V1_VERSION,
                                           PRDB_SDK_VALUE_STATE_VALUE,
                                           target_type, out->inline_buf, 4};
        } else {
            for (int k = 0; k < 8; ++k)
                out->inline_buf[k] = (uint8_t)((uint64_t)iv >> (56 - k * 8));
            out->val = (prdb_sdk_value_v1){sizeof(prdb_sdk_value_v1),
                                           PRDB_SDK_VALUE_ABI_V1_VERSION,
                                           PRDB_SDK_VALUE_STATE_VALUE,
                                           target_type, out->inline_buf, 8};
        }
        return PRDB_SDK_SQL_EVAL_OK;
    }
    if (target_type == PRDB_SDK_VALUE_TYPE_DECIMAL) {
        uint8_t v128[16] = {0};
        uint8_t src_scale = 0;
        if (out->val.type_code == PRDB_SDK_VALUE_TYPE_SMALLINT) {
            int16_t x = 0; prdb_sdk_value_get_smallint_v1(&out->val, &x);
            be128_from_i64(x, v128);
        } else if (out->val.type_code == PRDB_SDK_VALUE_TYPE_INTEGER) {
            int32_t x = 0; prdb_sdk_value_get_integer_v1(&out->val, &x);
            be128_from_i64(x, v128);
        } else if (out->val.type_code == PRDB_SDK_VALUE_TYPE_BIGINT) {
            int64_t x = 0; prdb_sdk_value_get_bigint_v1(&out->val, &x);
            be128_from_i64(x, v128);
        } else if (out->val.type_code == PRDB_SDK_VALUE_TYPE_DECIMAL &&
                   out->val.data_len == 16) {
            memcpy(v128, out->val.data, 16);
            src_scale = expr->kind == PRDB_SQL_EXPR_DECIMAL ? expr->u.dec_val.scale
                        : (expr->is_bound ? expr->bound_scale : target_scale);
        } else {
            return PRDB_SDK_SQL_EVAL_TYPE_MISMATCH;
        }
        while (src_scale < target_scale) { be128_mul_u32_signed(v128, 10U); ++src_scale; }
        while (src_scale > target_scale) { be128_div_u32_signed(v128, 10U); --src_scale; }
        (void)target_prec;
        prdb_sql_owned_val_free(out);
        memcpy(out->inline_buf, v128, 16);
        out->val = (prdb_sdk_value_v1){sizeof(prdb_sdk_value_v1),
                                       PRDB_SDK_VALUE_ABI_V1_VERSION,
                                       PRDB_SDK_VALUE_STATE_VALUE,
                                       PRDB_SDK_VALUE_TYPE_DECIMAL,
                                       out->inline_buf, 16};
        return PRDB_SDK_SQL_EVAL_OK;
    }
    if (target_type == PRDB_SDK_VALUE_TYPE_VARCHAR &&
        out->val.type_code == PRDB_SDK_VALUE_TYPE_TEXT) {
        out->val.type_code = PRDB_SDK_VALUE_TYPE_VARCHAR;
        return PRDB_SDK_SQL_EVAL_OK;
    }
    if (out->val.type_code != target_type) {
        return PRDB_SDK_SQL_EVAL_TYPE_MISMATCH;
    }
    return PRDB_SDK_SQL_EVAL_OK;
}

static int32_t exec_insert_unified(exec_ctx *ec,
                                   const prdb_sql_insert_ast *ins) {
    prdb_sdk_executor_relation_v1 rel = {0};
    prdb_sdk_sql_column_shape_v1 *cols =
        (prdb_sdk_sql_column_shape_v1 *)calloc(
            PRDB_SDK_SQL_MAX_RELATION_COLUMNS, sizeof(*cols));
    uint64_t resp_len = 0;
    const uint8_t *sc = ins->schema != NULL ? ins->schema : ec->schema;
    uint32_t sc_len = ins->schema != NULL ? ins->schema_len : ec->schema_len;

    if (cols == NULL) return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    if (prdb_sdk_executor_resolve_relation_v1(
            ec->host, sc, sc_len, ins->relation, ins->relation_len,
            ec->resp_buf, EXEC_RESP_BYTES, &resp_len, &rel, sizeof(rel), cols,
            PRDB_SDK_SQL_MAX_RELATION_COLUMNS) != PRDB_SDK_EXECUTOR_OK) {
        free(cols);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    uint32_t ncols = rel.column_count;
    uint32_t *col_map = (uint32_t *)calloc(ins->cols_per_row, sizeof(uint32_t));
    prdb_sdk_executor_insert_value_v1 *ivals =
        (prdb_sdk_executor_insert_value_v1 *)calloc(
            (size_t)ins->row_count * ncols, sizeof(*ivals));
    prdb_sql_owned_val *ovals = (prdb_sql_owned_val *)calloc(
        (size_t)ins->row_count * ncols, sizeof(*ovals));
    if (col_map == NULL || ivals == NULL || ovals == NULL) {
        free(cols); free(col_map); free(ivals); free(ovals);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    if (ins->column_count > 0) {
        if (ins->column_count != ins->cols_per_row) {
            free(cols); free(col_map); free(ivals); free(ovals);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        for (uint32_t i = 0; i < ins->column_count; ++i) {
            uint32_t found = UINT32_MAX;
            for (uint32_t c = 0; c < ncols; ++c) {
                if (bytes_ieq(ins->columns[i], ins->column_lens[i],
                              cols[c].name, cols[c].name_len)) {
                    found = c;
                    break;
                }
            }
            if (found == UINT32_MAX) {
                free(cols); free(col_map); free(ivals); free(ovals);
                return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
            col_map[i] = found;
        }
    } else {
        if (ins->cols_per_row != ncols) {
            free(cols); free(col_map); free(ivals); free(ovals);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        for (uint32_t c = 0; c < ncols; ++c) col_map[c] = c;
    }

    prdb_sql_eval_row_set rctx = {NULL, 0, ec->params, ec->param_count,
                                  ec->param_meta, NULL, 0, NULL, NULL};
    int32_t st = PRDB_SDK_SQL_DISPATCH_OK;
    for (uint32_t r = 0; r < ins->row_count; ++r) {
        for (uint32_t c = 0; c < ncols; ++c) {
            ivals[r * ncols + c].struct_size = sizeof(ivals[0]);
            ivals[r * ncols + c].abi_version = PRDB_SDK_EXECUTOR_ABI_V1_VERSION;
            ivals[r * ncols + c].state = PRDB_SDK_EXECUTOR_INSERT_DEFAULT;
        }
        for (uint32_t i = 0; i < ins->cols_per_row; ++i) {
            uint32_t c = col_map[i];
            const prdb_sql_expr *e = ins->rows[r][i];
            if (e == NULL) {
                ivals[r * ncols + c].state = PRDB_SDK_EXECUTOR_INSERT_DEFAULT;
            } else {
                if (eval_to_storage_val(
                        e, &rctx, cols[c].type_code, cols[c].decimal_precision,
                        cols[c].decimal_scale, &ovals[r * ncols + c]) !=
                    PRDB_SDK_SQL_EVAL_OK) {
                    st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                    break;
                }
                if (ovals[r * ncols + c].val.state ==
                    PRDB_SDK_VALUE_STATE_NULL) {
                    ivals[r * ncols + c].state = PRDB_SDK_EXECUTOR_INSERT_NULL;
                } else {
                    ivals[r * ncols + c].state = PRDB_SDK_EXECUTOR_INSERT_VALUE;
                    ivals[r * ncols + c].value = ovals[r * ncols + c].val;
                }
            }
        }
        if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
    }
    if (st == PRDB_SDK_SQL_DISPATCH_OK) {
        uint8_t *handles = (uint8_t *)calloc(ins->row_count, 16);
        if (handles == NULL ||
            prdb_sdk_executor_stage_inserts_v1(
                ec->host, rel.executor_handle, ivals, (uint16_t)ins->row_count,
                (uint16_t)ncols, ec->req_buf, EXEC_REQ_BYTES, ec->resp_buf,
                EXEC_RESP_BYTES, &resp_len, handles,
                (uint64_t)ins->row_count * 16) != PRDB_SDK_EXECUTOR_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        free(handles);
    }

    for (size_t i = 0; i < (size_t)ins->row_count * ncols; ++i)
        prdb_sql_owned_val_free(&ovals[i]);
    free(ovals);
    free(ivals);
    free(col_map);
    free(cols);
    return st;
}

/* Loads rows (+ row handles) for UPDATE/DELETE, using optimizer IndexPointScan
 * when available, falling back to scan_base_relation otherwise. Sets
 * *explain_only_out = 1 when EXPLAIN (non-ANALYZE) completed without mutating. */
static int32_t load_dml_target_table(exec_ctx *ec, const uint8_t *sc,
                                     uint32_t sc_len, const uint8_t *rel_name,
                                     uint32_t rel_len, prdb_sql_expr *where_expr,
                                     const char *dml_op_name, mat_table *t,
                                     uint8_t *explain_only_out) {
    *explain_only_out = 0;
    prdb_sdk_executor_relation_v1 rel = {0};
    mat_table meta;
    mat_table_init(&meta, 4 * 1024 * 1024);
    int32_t st = resolve_base_relation_meta(ec, sc, sc_len, rel_name, rel_len,
                                            &rel, &meta, NULL);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) {
        mat_table_free(&meta);
        return st;
    }
    table_slice ts = {rel_name, rel_len, NULL, 0, 0, meta.col_count};
    bind_scope bscope = {meta.cols, meta.col_count, &ts, 1};
    bind_env benv = {&bscope, 1, NULL, 0, NULL, 0};
    if (where_expr != NULL &&
        bind_expr(where_expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
        mat_table_free(&meta);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }

    prdb_sdk_optimizer_unified_plan_v1 *opt_plan = NULL;
    uint8_t *opt_resp = NULL;
    int has_opt = 0;
    int32_t plan_to_prof[PRDB_SDK_OPTIMIZER_MAX_PHYSICAL_NODES];
    for (uint32_t i = 0; i < PRDB_SDK_OPTIMIZER_MAX_PHYSICAL_NODES; ++i)
        plan_to_prof[i] = -1;

    if (ec->host->optimizer_request != NULL && where_expr != NULL) {
        opt_plan = (prdb_sdk_optimizer_unified_plan_v1 *)calloc(
            1, sizeof(*opt_plan));
        opt_resp = (uint8_t *)malloc(EXEC_RESP_BYTES);
        if (opt_plan != NULL && opt_resp != NULL) {
            uint64_t pt0 = ec->profiler != NULL ? prof_now_ns() : 0;
            has_opt = try_optimize_dml_filter(
                ec, sc, sc_len, rel_name, rel_len, meta.cols, meta.col_count,
                where_expr, opt_plan, opt_resp, EXEC_RESP_BYTES);
            if (ec->profiler != NULL) ec->profiler->plan_ns += prof_now_ns() - pt0;
        }
    }

    if (ec->profiler != NULL) {
        char ddetail[128];
        int rlen = rel_len > 48 ? 48 : (int)rel_len;
        snprintf(ddetail, sizeof(ddetail), "on %.*s", rlen,
                 (const char *)rel_name);
        prof_add_node(ec->profiler, 0, dml_op_name, ddetail, 0, 0.0, 0.0);
        if (has_opt) {
            prof_populate_from_plan_node(ec->profiler, opt_plan,
                                         opt_plan->root_index, 1,
                                         plan_to_prof);
        } else {
            prof_add_node(ec->profiler, 1, "SeqScan", ddetail, 0, 0.0, 0.0);
        }
        if (!ec->profiler->analyze) {
            *explain_only_out = 1;
            free(opt_plan);
            free(opt_resp);
            mat_table_free(&meta);
            return PRDB_SDK_SQL_DISPATCH_OK;
        }
    }

    uint64_t st0 = ec->profiler != NULL ? prof_now_ns() : 0;
    uint64_t ipc0 = ec->ipc_calls;
    int probed = 0;
    if (has_opt) {
        uint16_t nidx = 0;
        const prdb_sdk_optimizer_physical_node_v1 *pn = find_plan_node_by_tag(
            opt_plan, PRDB_OPTIMIZER_PHYSICAL_OP_INDEX_POINT_SCAN, &nidx);
        if (pn != NULL && pn->key_count > 0 && pn->key_count <= 8) {
            prdb_sdk_value_v1 kvals[8];
            uint8_t kbufs[8][16];
            int keys_ok = 1;
            int has_null = 0;
            for (uint32_t k = 0; k < pn->key_count; ++k) {
                const uint8_t *kp = pn->key_value_prefixes[k];
                uint32_t klen = pn->key_value_prefix_lens[k];
                if (kp == NULL && k == 0 && pn->has_predicate) {
                    kp = pn->predicate_prefix;
                    klen = pn->predicate_prefix_len;
                }
                if (!decode_plan_scalar_value(kp, klen,
                                              pn->key_columns[k].type_code, ec,
                                              &kvals[k], kbufs[k])) {
                    keys_ok = 0;
                    break;
                }
                if (kvals[k].state != PRDB_SDK_VALUE_STATE_VALUE) has_null = 1;
            }
            if (keys_ok) {
                t->col_count = meta.col_count;
                t->cols = (prdb_sdk_sql_column_shape_v1 *)calloc(
                    meta.col_count == 0 ? 1 : meta.col_count,
                    sizeof(prdb_sdk_sql_column_shape_v1));
                if (t->cols == NULL) {
                    free(opt_plan); free(opt_resp); mat_table_free(&meta);
                    return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                }
                for (uint32_t c = 0; c < meta.col_count; ++c) {
                    t->cols[c] = meta.cols[c];
                    t->cols[c].name = (const uint8_t *)prdb_sql_arena_strdup(
                        &t->arena, meta.cols[c].name, meta.cols[c].name_len);
                }
                if (has_null) {
                    probed = 1;
                } else {
                    prdb_sdk_value_v1 *cells = (prdb_sdk_value_v1 *)calloc(
                        meta.col_count == 0 ? 1 : meta.col_count,
                        sizeof(*cells));
                    uint8_t matched = 0, row_handle[16] = {0};
                    uint32_t cell_count = 0;
                    uint64_t resp_len = 0;
                    if (cells != NULL) {
                        int32_t pst = prdb_sdk_executor_probe_unique_index_v1(
                            ec->host, rel.executor_handle, pn->index_id, kvals,
                            (uint16_t)pn->key_count, NULL, 0, ec->req_buf,
                            EXEC_REQ_BYTES, ec->batch_buf, EXEC_RESP_BYTES,
                            &resp_len, &matched, row_handle, cells,
                            meta.col_count, &cell_count);
                        ++ec->ipc_calls;
                        if (pst == PRDB_SDK_EXECUTOR_OK) {
                            probed = 1;
                            if (matched && cell_count == meta.col_count) {
                                if (!mat_table_append_row(t, cells, row_handle)) {
                                    free(cells); free(opt_plan); free(opt_resp);
                                    mat_table_free(&meta);
                                    return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
                                }
                            }
                            if (ec->profiler != NULL && plan_to_prof[nidx] >= 0) {
                                sql_profile_node *pr =
                                    &ec->profiler->nodes[plan_to_prof[nidx]];
                                pr->actual_rows += matched ? 1 : 0;
                                pr->elapsed_ns += prof_now_ns() - st0;
                                pr->ipc_calls += ec->ipc_calls - ipc0;
                            }
                        }
                        free(cells);
                    }
                    if (!probed) {
                        free(t->cols);
                        t->cols = NULL;
                        t->col_count = 0;
                    }
                }
            }
        }
    }
    free(opt_plan);
    free(opt_resp);
    mat_table_free(&meta);

    if (!probed) {
        st = scan_base_relation(ec, sc, sc_len, rel_name, rel_len, 1, t);
        if (ec->profiler != NULL && ec->profiler->node_count > 1) {
            sql_profile_node *pr = &ec->profiler->nodes[1];
            pr->actual_rows += t->row_count;
            pr->elapsed_ns += prof_now_ns() - st0;
            pr->ipc_calls += ec->ipc_calls - ipc0;
        }
    }
    return st;
}

static int32_t exec_update_unified(exec_ctx *ec,
                                   const prdb_sql_update_ast *upd) {
    const uint8_t *sc = upd->schema != NULL ? upd->schema : ec->schema;
    uint32_t sc_len = upd->schema != NULL ? upd->schema_len : ec->schema_len;
    mat_table t;
    mat_table_init(&t, 64 * 1024 * 1024);
    uint8_t explain_only = 0;
    int32_t st = load_dml_target_table(ec, sc, sc_len, upd->relation,
                                       upd->relation_len, upd->where_expr,
                                       "Update", &t, &explain_only);
    if (st != PRDB_SDK_SQL_DISPATCH_OK || explain_only) {
        mat_table_free(&t);
        return st;
    }

    table_slice ts = {upd->relation, upd->relation_len, NULL, 0, 0, t.col_count};
    bind_scope bscope = {t.cols, t.col_count, &ts, 1};
    bind_env benv = {&bscope, 1, NULL, 0, NULL, 0};
    if (bind_expr(upd->where_expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
        mat_table_free(&t);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    uint32_t *assign_ords =
        (uint32_t *)calloc(upd->assignment_count, sizeof(uint32_t));
    if (assign_ords == NULL) {
        mat_table_free(&t);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    for (uint32_t i = 0; i < upd->assignment_count; ++i) {
        uint32_t ord = UINT32_MAX;
        for (uint32_t c = 0; c < t.col_count; ++c) {
            if (bytes_ieq(upd->assignments[i].column,
                          upd->assignments[i].column_len, t.cols[c].name,
                          t.cols[c].name_len)) {
                ord = c;
                break;
            }
        }
        if (ord == UINT32_MAX ||
            bind_expr(upd->assignments[i].expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
            free(assign_ords);
            mat_table_free(&t);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        assign_ords[i] = ord;
    }

    prdb_sdk_executor_relation_v1 rel = {0};
    prdb_sdk_sql_column_shape_v1 *cols =
        (prdb_sdk_sql_column_shape_v1 *)calloc(
            PRDB_SDK_SQL_MAX_RELATION_COLUMNS, sizeof(*cols));
    uint64_t resp_len = 0;
    if (cols == NULL ||
        prdb_sdk_executor_resolve_relation_v1(
            ec->host, sc, sc_len, upd->relation, upd->relation_len,
            ec->resp_buf, EXEC_RESP_BYTES, &resp_len, &rel, sizeof(rel), cols,
            PRDB_SDK_SQL_MAX_RELATION_COLUMNS) != PRDB_SDK_EXECUTOR_OK) {
        free(cols);
        free(assign_ords);
        mat_table_free(&t);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }
    free(cols);

    prdb_sdk_executor_update_patch_v1 *patches =
        (prdb_sdk_executor_update_patch_v1 *)calloc(
            upd->assignment_count, sizeof(*patches));
    prdb_sql_owned_val *ovals = (prdb_sql_owned_val *)calloc(
        upd->assignment_count, sizeof(*ovals));
    if (patches == NULL || ovals == NULL) {
        free(patches); free(ovals); free(assign_ords);
        mat_table_free(&t);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }

    for (uint32_t r = 0; r < t.row_count; ++r) {
        prdb_sql_eval_scope escope = {t.cols, t.rows[r].cells, t.col_count};
        prdb_sql_eval_row_set rctx = {&escope, 1, ec->params, ec->param_count,
                                      ec->param_meta, NULL, 0, NULL, NULL};
        if (upd->where_expr != NULL) {
            uint32_t truth = 0;
            if (prdb_sql_eval_truth_v1(upd->where_expr, &rctx, &truth) !=
                PRDB_SDK_SQL_EVAL_OK) {
                st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
            if (truth != PRDB_SDK_SQL_TRUTH_TRUE) continue;
        }
        if (!t.rows[r].has_handle) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            break;
        }
        for (uint32_t a = 0; a < upd->assignment_count; ++a) {
            uint32_t ord = assign_ords[a];
            if (eval_to_storage_val(upd->assignments[a].expr, &rctx,
                                    t.cols[ord].type_code,
                                    t.cols[ord].decimal_precision,
                                    t.cols[ord].decimal_scale,
                                    &ovals[a]) != PRDB_SDK_SQL_EVAL_OK) {
                st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                break;
            }
            patches[a].struct_size = sizeof(patches[0]);
            patches[a].abi_version = PRDB_SDK_EXECUTOR_ABI_V1_VERSION;
            patches[a].ordinal = ord;
            patches[a].value = ovals[a].val;
        }
        if (st == PRDB_SDK_SQL_DISPATCH_OK) {
            if (prdb_sdk_executor_stage_updates_v1(
                    ec->host, t.rows[r].row_handle, 1, patches,
                    (uint16_t)upd->assignment_count, ec->req_buf,
                    EXEC_REQ_BYTES, ec->resp_buf, EXEC_RESP_BYTES,
                    &resp_len) != PRDB_SDK_EXECUTOR_OK) {
                st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
        }
        for (uint32_t a = 0; a < upd->assignment_count; ++a)
            prdb_sql_owned_val_free(&ovals[a]);
        if (st != PRDB_SDK_SQL_DISPATCH_OK) break;
    }

    free(ovals);
    free(patches);
    free(assign_ords);
    mat_table_free(&t);
    return st;
}

static int32_t exec_delete_unified(exec_ctx *ec,
                                   const prdb_sql_delete_ast *del) {
    const uint8_t *sc = del->schema != NULL ? del->schema : ec->schema;
    uint32_t sc_len = del->schema != NULL ? del->schema_len : ec->schema_len;
    mat_table t;
    mat_table_init(&t, 64 * 1024 * 1024);
    uint8_t explain_only = 0;
    int32_t st = load_dml_target_table(ec, sc, sc_len, del->relation,
                                       del->relation_len, del->where_expr,
                                       "Delete", &t, &explain_only);
    if (st != PRDB_SDK_SQL_DISPATCH_OK || explain_only) {
        mat_table_free(&t);
        return st;
    }

    table_slice ts = {del->relation, del->relation_len, NULL, 0, 0, t.col_count};
    bind_scope bscope = {t.cols, t.col_count, &ts, 1};
    bind_env benv = {&bscope, 1, NULL, 0, NULL, 0};
    if (bind_expr(del->where_expr, &benv) != PRDB_SDK_SQL_BIND_OK) {
        mat_table_free(&t);
        return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
    }

    uint8_t *handles = (uint8_t *)malloc(
        (t.row_count == 0 ? 1 : t.row_count) * 16);
    uint32_t hcount = 0;
    if (handles == NULL) {
        mat_table_free(&t);
        return PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
    }
    for (uint32_t r = 0; r < t.row_count; ++r) {
        if (del->where_expr != NULL) {
            prdb_sql_eval_scope escope = {t.cols, t.rows[r].cells, t.col_count};
            prdb_sql_eval_row_set rctx = {
                &escope, 1, ec->params, ec->param_count, ec->param_meta, NULL,
                0, NULL, NULL};
            uint32_t truth = 0;
            if (prdb_sql_eval_truth_v1(del->where_expr, &rctx, &truth) !=
                PRDB_SDK_SQL_EVAL_OK) {
                free(handles);
                mat_table_free(&t);
                return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
            }
            if (truth != PRDB_SDK_SQL_TRUTH_TRUE) continue;
        }
        if (!t.rows[r].has_handle) {
            free(handles);
            mat_table_free(&t);
            return PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
        memcpy(handles + (size_t)hcount * 16, t.rows[r].row_handle, 16);
        ++hcount;
    }
    if (hcount > 0) {
        uint64_t resp_len = 0;
        if (prdb_sdk_executor_stage_deletes_v1(
                ec->host, handles, (uint16_t)hcount, ec->req_buf,
                EXEC_REQ_BYTES, ec->resp_buf, EXEC_RESP_BYTES, &resp_len) !=
            PRDB_SDK_EXECUTOR_OK) {
            st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
        }
    }
    free(handles);
    mat_table_free(&t);
    return st;
}

/* --- Top-level entry point --- */

PRDB_SDK_INTERNAL int32_t prdb_sql_execute_unified_v1(
    const prdb_host_api_v1 *host, const uint8_t *schema,
    uint32_t schema_len, const uint8_t *sql, uint64_t sql_len,
    const uint8_t *parameters, uint64_t parameters_len) {
    prdb_sql_arena ast_arena;
    prdb_sql_stmt_ast stmt = {0};
    exec_ctx ec = {0};
    int32_t st = PRDB_SDK_SQL_DISPATCH_OK;

    if (host == NULL || host->struct_size < sizeof(*host) ||
        host->abi_version != PRDB_QUERY_ABI_VERSION ||
        host->statement_failure == NULL || schema == NULL || schema_len == 0 ||
        schema_len > 128 || sql == NULL || sql_len == 0 ||
        sql_len > PRDB_SDK_SQL_MAX_QUERY_BYTES ||
        parameters_len > PRDB_SDK_SQL_DISPATCH_MAX_PARAMETER_BYTES ||
        (parameters_len != 0 && parameters == NULL)) {
        if (host != NULL && host->statement_failure != NULL) {
            host->statement_failure(host->context,
                                    PRDB_SDK_SQL_DISPATCH_INVALID_ARGUMENT);
        }
        return PRDB_SDK_SQL_DISPATCH_INVALID_ARGUMENT;
    }

    prdb_sql_arena_init(&ast_arena, 16 * 1024 * 1024);
    if (prdb_sql_parse_statement_v1(&ast_arena, sql, sql_len, &stmt, NULL) !=
        PRDB_SDK_SQL_OK) {
        prdb_sql_arena_free(&ast_arena);
        host->statement_failure(host->context,
                                PRDB_SDK_SQL_DISPATCH_INVALID_ARGUMENT);
        return PRDB_SDK_SQL_DISPATCH_INVALID_ARGUMENT;
    }

    /* Decode parameters if present */
    uint32_t declared_count = 0, param_count = 0;
    prdb_sdk_value_v1 *values = NULL;
    uint8_t (*payloads)[16] = NULL;
    prdb_sdk_sql_parameter_metadata_v1 *meta = NULL;
    if (parameters_len >= 8 && parameters != NULL &&
        memcmp(parameters, "PSP1", 4) == 0) {
        declared_count = (uint32_t)(((uint16_t)parameters[4] << 8) | parameters[5]);
    }
    if (declared_count > 0) {
        values = (prdb_sdk_value_v1 *)calloc(declared_count, sizeof(*values));
        payloads = (uint8_t (*)[16])calloc(declared_count, sizeof(*payloads));
        meta = (prdb_sdk_sql_parameter_metadata_v1 *)calloc(declared_count,
                                                            sizeof(*meta));
        if (values == NULL || payloads == NULL || meta == NULL ||
            prdb_sdk_sql_decode_parameters_v1(
                parameters, parameters_len, values, declared_count, meta,
                declared_count, &param_count) != PRDB_SDK_SQL_DISPATCH_OK) {
            free(values); free(payloads); free(meta);
            prdb_sql_arena_free(&ast_arena);
            host->statement_failure(host->context,
                                    PRDB_SDK_SQL_DISPATCH_INVALID_PARAMETERS);
            return PRDB_SDK_SQL_DISPATCH_INVALID_PARAMETERS;
        }
        /* Normalize little-endian PSP1 fixed-width payloads to big-endian */
        for (uint32_t i = 0; i < param_count; ++i) {
            if (values[i].state != PRDB_SDK_VALUE_STATE_VALUE) continue;
            uint32_t tc = values[i].type_code;
            if ((tc == PRDB_SDK_VALUE_TYPE_SMALLINT && values[i].data_len == 2) ||
                ((tc == PRDB_SDK_VALUE_TYPE_INTEGER ||
                  tc == PRDB_SDK_VALUE_TYPE_DATE) &&
                 values[i].data_len == 4) ||
                ((tc == PRDB_SDK_VALUE_TYPE_BIGINT ||
                  tc == PRDB_SDK_VALUE_TYPE_TIMESTAMPTZ) &&
                 values[i].data_len == 8) ||
                (tc == PRDB_SDK_VALUE_TYPE_DECIMAL && values[i].data_len == 16)) {
                for (uint64_t b = 0; b < values[i].data_len; ++b) {
                    payloads[i][b] = values[i].data[values[i].data_len - 1 - b];
                }
                values[i].data = payloads[i];
            }
        }
    }

    ec.host = host;
    ec.schema = schema;
    ec.schema_len = schema_len;
    ec.params = values;
    ec.param_count = param_count;
    ec.param_meta = meta;
    ec.resp_buf = (uint8_t *)malloc(EXEC_RESP_BYTES);
    ec.batch_buf = (uint8_t *)malloc(EXEC_RESP_BYTES);
    ec.req_buf = (uint8_t *)malloc(EXEC_REQ_BYTES);
    ec.result_buf = (uint8_t *)malloc(PRDB_SDK_SQL_RESULT_MAX_BYTES);
    if (ec.resp_buf == NULL || ec.batch_buf == NULL || ec.req_buf == NULL ||
        ec.result_buf == NULL) {
        st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        goto cleanup;
    }

    uint8_t bresp[PRDB_QUERY_WORKLOAD_BUDGETS_WIRE_BYTES] = {0};
    uint64_t brlen = 0;
    if (prdb_sdk_executor_get_workload_budgets_v1(
            host, bresp, sizeof(bresp), &brlen, &ec.budgets,
            sizeof(ec.budgets)) != PRDB_SDK_EXECUTOR_OK) {
        ec.budgets.sql_exec_max_scan_pages = 1000000;
    }

    if (stmt.kind == PRDB_SQL_STMT_SELECT) {
        mat_table out_t;
        mat_table_init(&out_t, 64 * 1024 * 1024);
        st = exec_select_to_table(&ec, stmt.u.select, NULL, 0, &out_t);
        if (st == PRDB_SDK_SQL_DISPATCH_OK) {
            uint32_t *ordinals = (uint32_t *)calloc(
                out_t.col_count == 0 ? 1 : out_t.col_count, sizeof(uint32_t));
            if (ordinals == NULL) {
                st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
            } else {
                for (uint32_t c = 0; c < out_t.col_count; ++c) ordinals[c] = c;
                for (uint32_t r = 0; r < out_t.row_count; ++r) {
                    uint64_t olen = 0;
                    if (prdb_sdk_sql_write_projected_result_v1(
                            host, out_t.cols, out_t.col_count, ordinals,
                            out_t.rows[r].cells, out_t.col_count, ec.result_buf,
                            PRDB_SDK_SQL_RESULT_MAX_BYTES, &olen) !=
                        PRDB_SDK_SQL_RESULT_OK) {
                        st = PRDB_SDK_SQL_DISPATCH_EXECUTION_ERROR;
                        break;
                    }
                }
                free(ordinals);
            }
        }
        mat_table_free(&out_t);
    } else if (stmt.kind == PRDB_SQL_STMT_INSERT) {
        st = exec_insert_unified(&ec, stmt.u.insert);
    } else if (stmt.kind == PRDB_SQL_STMT_UPDATE) {
        st = exec_update_unified(&ec, stmt.u.update);
    } else if (stmt.kind == PRDB_SQL_STMT_DELETE) {
        st = exec_delete_unified(&ec, stmt.u.del);
    } else if (stmt.kind == PRDB_SQL_STMT_EXPLAIN && stmt.u.explain.inner != NULL) {
        sql_profiler *prof = (sql_profiler *)calloc(1, sizeof(*prof));
        if (prof == NULL) {
            st = PRDB_SDK_SQL_DISPATCH_RESOURCE_ERROR;
        } else {
            prof->analyze = stmt.u.explain.analyze;
            ec.profiler = prof;
            const prdb_sql_stmt_ast *inner = stmt.u.explain.inner;
            uint64_t exec_t0 = prof_now_ns();
            uint64_t out_rows = 0;
            if (inner->kind == PRDB_SQL_STMT_SELECT) {
                mat_table out_t;
                mat_table_init(&out_t, 64 * 1024 * 1024);
                st = exec_select_to_table(&ec, inner->u.select, NULL, 0, &out_t);
                out_rows = out_t.row_count;
                mat_table_free(&out_t);
            } else if (inner->kind == PRDB_SQL_STMT_UPDATE) {
                st = exec_update_unified(&ec, inner->u.update);
            } else if (inner->kind == PRDB_SQL_STMT_DELETE) {
                st = exec_delete_unified(&ec, inner->u.del);
            } else if (inner->kind == PRDB_SQL_STMT_INSERT) {
                prof_add_node(prof, 0, "Insert", NULL, 0, 0.0, 0.0);
                if (prof->analyze) {
                    st = exec_insert_unified(&ec, inner->u.insert);
                }
            }
            uint64_t total_ns = prof_now_ns() - exec_t0;
            prof->exec_ns =
                total_ns > prof->plan_ns ? (total_ns - prof->plan_ns) : 0;
            if (prof->analyze && prof->node_count > 0) {
                if (prof->nodes[0].actual_rows == 0)
                    prof->nodes[0].actual_rows = out_rows;
                if (prof->nodes[0].elapsed_ns == 0)
                    prof->nodes[0].elapsed_ns = prof->exec_ns;
            }
            ec.profiler = NULL;
            if (st == PRDB_SDK_SQL_DISPATCH_OK) {
                st = prof_emit_result(&ec, prof);
            }
            free(prof);
        }
    }

cleanup:
    free(ec.ctes);
    free(ec.resp_buf);
    free(ec.batch_buf);
    free(ec.req_buf);
    free(ec.result_buf);
    free(values);
    free(payloads);
    free(meta);
    prdb_sql_arena_free(&ast_arena);
    if (st != PRDB_SDK_SQL_DISPATCH_OK) {
        host->statement_failure(host->context, (uint32_t)st);
    }
    return st;
}
