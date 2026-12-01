#ifndef PRDB_SQL_GROUP_EXEC_INTERNAL_H
#define PRDB_SQL_GROUP_EXEC_INTERNAL_H

#include "prdb_sdk_sql_exec_v1.h"

/* Dispatcher-only bounded attempt. Its capacity errors precede any result
 * callback and can be retried after the scan closes. */
__attribute__((visibility("hidden"))) int32_t prdb_sql_try_group_typed(
    const prdb_host_api_v1 *host_v3, const uint8_t *schema,
    uint32_t schema_len, const uint8_t *sql, uint64_t sql_len,
    const prdb_sdk_value_v1 *parameters,
    const prdb_sdk_sql_parameter_metadata_v1 *parameter_metadata,
    uint32_t parameter_count,
    uint16_t max_candidates, uint32_t max_batch_bytes,
    uint8_t *planner_response, uint64_t planner_response_capacity,
    uint8_t *executor_response, uint64_t executor_response_capacity,
    uint8_t *batch_response, uint64_t batch_response_capacity,
    prdb_sdk_sql_column_shape_v1 *planner_columns,
    uint32_t planner_column_capacity,
    prdb_sdk_sql_column_shape_v1 *executor_columns,
    uint32_t executor_column_capacity, prdb_sdk_value_v1 *cell_scratch,
    uint32_t cell_scratch_capacity, uint8_t *materialized_bytes,
    uint64_t materialized_bytes_capacity,
    prdb_sdk_sql_group_row_v1_fn on_group, void *result_context);

#endif
