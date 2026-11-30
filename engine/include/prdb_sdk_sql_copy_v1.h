#ifndef PRDB_SDK_SQL_COPY_V1_H
#define PRDB_SDK_SQL_COPY_V1_H

#include "prdb_query_abi_v1.h"
#include "prdb_sdk_executor_v1.h"
#include "prdb_sdk_sql_v1.h"

#define PRDB_SDK_SQL_COPY_ABI_V1_VERSION UINT32_C(1)
#define PRDB_SDK_SQL_MAX_COPY_COLUMNS UINT32_C(4096)
/* Upper bound on rows decoded per inner copy_rows_data chunk, shared between
 * the caller's insert_values sizing (sql_dispatch_v1.c) and
 * prdb_sdk_sql_execute_copy_v1's own derivation of how many rows fit in the
 * capacity it was given (sql_copy_exec_v1.c) -- see
 * prdb_sdk_sql_execute_copy_v1's insert_value_capacity doc below. */
#define PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS UINT32_C(4096)

/*
 * COPY <relation> [(<col>, <col>, ...)] FROM BINARY
 *
 * Unlike INSERT, COPY carries no row values in the SQL text itself: the
 * row payload is the invocation's separately-admitted copy_rows_data blob
 * (see prdb_invocation_v1), decoded directly into typed cells by
 * prdb_sdk_sql_execute_copy_v1 without going through this parser again per
 * row.
 */
typedef struct prdb_sdk_copy_v1 {
    uint32_t struct_size;
    uint32_t abi_version;
    const uint8_t *sql;
    uint64_t sql_len;
    prdb_sdk_sql_span_v1 relation;
    uint32_t column_count;
    prdb_sdk_sql_span_v1 columns[PRDB_SDK_SQL_MAX_COPY_COLUMNS];
} prdb_sdk_copy_v1;

int32_t prdb_sdk_sql_parse_copy_v1(const uint8_t *sql, uint64_t sql_len,
                                   prdb_sdk_copy_v1 *out,
                                   uint32_t out_capacity,
                                   uint32_t *error_offset_out);

/* Declared here (rather than prdb_sdk_sql_exec_v1.h) since it needs
 * prdb_sdk_copy_v1; prdb_sdk_sql_dispatch_v1.h includes this header to call
 * it. See engine/sdk/sql_copy_exec_v1.c for the implementation. */
int32_t prdb_sdk_sql_execute_copy_v1(
    const prdb_host_api_v1 *host, const uint8_t *schema, uint32_t schema_len,
    const uint8_t *sql, uint64_t sql_len, const uint8_t *copy_rows_data,
    uint64_t copy_rows_data_len, uint8_t *planner_response,
    uint64_t planner_response_capacity, uint8_t *executor_response,
    uint64_t executor_response_capacity, uint8_t *insert_request,
    uint64_t insert_request_capacity,
    prdb_sdk_sql_column_shape_v1 *planner_columns,
    uint32_t planner_column_capacity,
    prdb_sdk_sql_column_shape_v1 *executor_columns,
    uint32_t executor_column_capacity,
    /* insert_values must hold at least enough cells for one row
     * (resolved.column_count); the function derives its own internal
     * decode-chunk row count as
     * min(PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS, insert_value_capacity /
     * resolved.column_count) once the relation is resolved, so a caller
     * sizing this buffer off a merely-approximate column count (e.g. a
     * cheap pre-resolve probe) still gets a correct, just not necessarily
     * maximally large, chunk size. */
    prdb_sdk_executor_insert_value_v1 *insert_values,
    uint32_t insert_value_capacity, uint32_t *inserted_count_out);

#endif
