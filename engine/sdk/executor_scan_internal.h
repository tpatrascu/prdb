#ifndef PRDB_EXECUTOR_SCAN_INTERNAL_H
#define PRDB_EXECUTOR_SCAN_INTERNAL_H

#include "prdb_sdk_executor_v1.h"

#ifndef PRDB_SDK_INTERNAL
#define PRDB_SDK_INTERNAL __attribute__((visibility("hidden")))
#endif

PRDB_SDK_INTERNAL int32_t prdb_executor_decode_relation_with_ids(
    const uint8_t *payload, uint64_t payload_len,
    uint8_t relation_id_out[16], uint8_t executor_handle_out[16],
    const uint8_t **name_out, uint32_t *name_len_out,
    uint32_t *column_count_out, uint32_t output_capacity,
    prdb_sdk_sql_column_shape_v1 *columns, uint32_t column_capacity,
    uint8_t (*column_ids)[16]);

PRDB_SDK_INTERNAL int32_t prdb_executor_resolve_relation_with_ids(
    const prdb_host_api_v1 *host, const uint8_t *schema, uint32_t schema_len,
    const uint8_t *relation, uint32_t relation_len, uint8_t *response,
    uint64_t response_capacity, uint64_t *response_len,
    prdb_sdk_executor_relation_v1 *out, uint32_t out_capacity,
    prdb_sdk_sql_column_shape_v1 *columns, uint32_t column_capacity,
    uint8_t (*column_ids)[16]);

PRDB_SDK_INTERNAL int32_t prdb_executor_open_projected_scan(
    const prdb_host_api_v1 *host, const uint8_t executor_handle[16],
    const uint8_t (*column_ids)[16], uint16_t column_count, uint8_t *request,
    uint64_t request_capacity, uint8_t *response, uint64_t response_capacity,
    uint64_t *response_len, uint8_t cursor_out[16]);

#endif
