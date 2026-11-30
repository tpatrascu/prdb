#include "prdb_sdk_sql_exec_v1.h"
#include "prdb_sdk_sql_v1.h"
#include "prdb_sdk_sql_copy_v1.h"
#include "prdb_query_abi_payload_codecs.h"
#include "sql_internal.h"

#include <string.h>

/* magic(4) + format_version(2) + column_count(2), all big-endian; see
 * engine/src/copy_rows.rs::HEADER_LEN. */
#define COPY_ROWS_HEADER_BYTES 8

static int32_t copy_fail_statement(const prdb_host_api_v1 *host, int32_t status) {
    if (status != PRDB_SDK_SQL_EXEC_OK) {
        (void)host->statement_failure(host->context, PRDB_QUERY_STATEMENT_FAILURE_SQL);
    }
    return status;
}

static int copy_same_relation_shape(const prdb_sdk_planner_relation_v1 *planned,
                                    const prdb_sdk_executor_relation_v1 *resolved,
                                    const prdb_sdk_sql_column_shape_v1 *planned_columns,
                                    const prdb_sdk_sql_column_shape_v1 *resolved_columns) {
    if (memcmp(planned->relation_id, resolved->relation_id, 16) != 0 ||
        planned->column_count != resolved->column_count ||
        planned->name_len != resolved->name_len ||
        memcmp(planned->name, resolved->name, planned->name_len) != 0) return 0;
    for (uint32_t index = 0; index < planned->column_count; ++index) {
        const prdb_sdk_sql_column_shape_v1 *a = &planned_columns[index];
        const prdb_sdk_sql_column_shape_v1 *b = &resolved_columns[index];
        if (a->ordinal != b->ordinal || a->type_code != b->type_code ||
            a->decimal_precision != b->decimal_precision ||
            a->decimal_scale != b->decimal_scale || a->name_len != b->name_len ||
            memcmp(a->name, b->name, a->name_len) != 0) return 0;
    }
    return 1;
}

static int copy_span_matches_name(const uint8_t *sql, prdb_sdk_sql_span_v1 span,
                                  const uint8_t *name, uint32_t name_len) {
    if (name == NULL || span.length != name_len) return 0;
    for (uint32_t index = 0; index < span.length; ++index) {
        uint8_t left = sql[span.offset + index];
        uint8_t right = name[index];
        if (left >= 'A' && left <= 'Z') left = (uint8_t)(left - 'A' + 'a');
        if (right >= 'A' && right <= 'Z') right = (uint8_t)(right - 'A' + 'a');
        if (left != right) return 0;
    }
    return 1;
}

static uint16_t copy_read_u16(const uint8_t *bytes) {
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static uint32_t copy_read_u32(const uint8_t *bytes) {
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | bytes[3];
}

/* Decode one mutation-tagged cell from the CPY1 row stream directly into an
 * executor insert value, with no SQL AST involved. `row_end` bounds the
 * enclosing row; `*offset` is absolute into `bytes`. Byte-for-byte matches
 * engine/src/copy_rows.rs's encoder, reusing the same generated codecs
 * (prdb_decode_mutation_cell_tag_record / prdb_decode_scalar_value_record)
 * the Rust side's StageInsertRequest cell encoding already uses. */
static int32_t copy_decode_cell(const uint8_t *bytes, uint64_t row_end,
                                uint64_t *offset,
                                prdb_sdk_executor_insert_value_v1 *out) {
    uint8_t state;
    if (*offset + PRDB_MUTATION_CELL_TAG_RECORD_HEADER_BYTES > row_end ||
        !prdb_decode_mutation_cell_tag_record(
            bytes + *offset, PRDB_MUTATION_CELL_TAG_RECORD_HEADER_BYTES, &state)) {
        return 0;
    }
    *offset += PRDB_MUTATION_CELL_TAG_RECORD_HEADER_BYTES;
    out->struct_size = sizeof(*out);
    out->abi_version = PRDB_SDK_EXECUTOR_ABI_V1_VERSION;
    if (state == 2) {
        out->state = PRDB_SDK_EXECUTOR_INSERT_DEFAULT;
        out->value = (prdb_sdk_value_v1){0};
        return 1;
    }
    if (state == 1) {
        out->state = PRDB_SDK_EXECUTOR_INSERT_NULL;
        out->value = (prdb_sdk_value_v1){
            sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
            PRDB_SDK_VALUE_STATE_NULL, 0, NULL, 0};
        return 1;
    }
    if (state != 0) return 0;
    uint8_t type_code;
    uint32_t value_length;
    if (*offset + PRDB_SCALAR_VALUE_RECORD_HEADER_BYTES > row_end ||
        !prdb_decode_scalar_value_record(
            bytes + *offset, PRDB_SCALAR_VALUE_RECORD_HEADER_BYTES, &type_code,
            &value_length)) {
        return 0;
    }
    *offset += PRDB_SCALAR_VALUE_RECORD_HEADER_BYTES;
    if (*offset + value_length > row_end) return 0;
    const uint8_t *value_bytes;
    size_t value_bytes_len;
    if (!prdb_decode_scalar_value_record_value_bytes(
            bytes + *offset, value_length, value_length, &value_bytes,
            &value_bytes_len)) {
        return 0;
    }
    *offset += value_length;
    out->state = PRDB_SDK_EXECUTOR_INSERT_VALUE;
    out->value = (prdb_sdk_value_v1){
        sizeof(prdb_sdk_value_v1), PRDB_SDK_VALUE_ABI_V1_VERSION,
        PRDB_SDK_VALUE_STATE_VALUE, type_code, value_bytes,
        (uint64_t)value_bytes_len};
    if (prdb_sdk_value_validate_v1(&out->value) != PRDB_SDK_VALUE_VALID) return 0;
    return 1;
}

/* Executes `COPY <relation> [(<cols>)] FROM BINARY`: resolves the relation
 * exactly like batched INSERT, then decodes rows straight out of
 * `copy_rows_data` (the invocation's bound CPY1 payload) into
 * prdb_sdk_executor_insert_value_v1 cells, skipping SQL parsing entirely for
 * every row. Each decoded row still flows through
 * prdb_sdk_executor_stage_inserts_v1 -> Operation::StageInserts ->
 * stage_insert_authorized_inner, so grants/RLS/CHECK/NOT NULL validation is
 * identical to a literal INSERT of the same row. */
int32_t prdb_sdk_sql_execute_copy_v1(
    const prdb_host_api_v1 *host_v3, const uint8_t *schema,
    uint32_t schema_len, const uint8_t *sql, uint64_t sql_len,
    const uint8_t *copy_rows_data, uint64_t copy_rows_data_len,
    uint8_t *planner_response, uint64_t planner_response_capacity,
    uint8_t *executor_response, uint64_t executor_response_capacity,
    uint8_t *insert_request, uint64_t insert_request_capacity,
    prdb_sdk_sql_column_shape_v1 *planner_columns,
    uint32_t planner_column_capacity,
    prdb_sdk_sql_column_shape_v1 *executor_columns,
    uint32_t executor_column_capacity,
    prdb_sdk_executor_insert_value_v1 *insert_values,
    uint32_t insert_value_capacity, uint32_t *inserted_count_out) {
    prdb_sdk_copy_v1 statement = {0};
    prdb_sdk_planner_relation_v1 planned = {0};
    prdb_sdk_executor_relation_v1 resolved = {0};
    uint64_t planner_response_len = 0;
    uint64_t executor_response_len = 0;
    int32_t status;
    prdb_host_api_v1 base_host;
    const prdb_host_api_v1 *host;

    if (host_v3 == NULL || host_v3->struct_size < sizeof(*host_v3) ||
        host_v3->abi_version != PRDB_QUERY_ABI_VERSION ||
        host_v3->statement_failure == NULL ||
        host_v3->executor_request == NULL || host_v3->planner_request == NULL) {
        return PRDB_SDK_SQL_EXEC_INVALID_ARGUMENT;
    }
    base_host = (prdb_host_api_v1){
        sizeof(prdb_host_api_v1), PRDB_QUERY_ABI_VERSION, host_v3->context,
        host_v3->executor_request, host_v3->planner_request,
        host_v3->write_result};
    host = &base_host;
    if (schema == NULL || sql == NULL || planner_response == NULL ||
        executor_response == NULL || insert_request == NULL ||
        planner_columns == NULL || executor_columns == NULL ||
        insert_values == NULL || inserted_count_out == NULL ||
        planner_column_capacity == 0 || executor_column_capacity == 0 ||
        planner_response_capacity == 0 || executor_response_capacity == 0 ||
        insert_request_capacity == 0 ||
        insert_request_capacity > PRDB_QUERY_MAX_IPC_REQUEST_BYTES) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_INVALID_ARGUMENT);
    }
    if (copy_rows_data == NULL || copy_rows_data_len < COPY_ROWS_HEADER_BYTES ||
        memcmp(copy_rows_data, "CPY1", 4) != 0) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
    }
    status = prdb_sdk_sql_parse_copy_v1(sql, sql_len, &statement, sizeof(statement),
                                        NULL);
    if (status != PRDB_SDK_SQL_OK) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
    }
    status = prdb_sdk_planner_describe_relation_v1(
        host, schema, schema_len, sql + statement.relation.offset,
        statement.relation.length, planner_response, planner_response_capacity,
        &planner_response_len, &planned, sizeof(planned), planner_columns,
        planner_column_capacity);
    if (status != PRDB_SDK_PLANNER_REQUEST_OK) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_PLANNER_ERROR);
    }
    status = prdb_sdk_executor_resolve_relation_v1(
        host, schema, schema_len, sql + statement.relation.offset,
        statement.relation.length, executor_response, executor_response_capacity,
        &executor_response_len, &resolved, sizeof(resolved), executor_columns,
        executor_column_capacity);
    if (status != PRDB_SDK_EXECUTOR_OK) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_EXECUTOR_ERROR);
    }
    if (!copy_same_relation_shape(&planned, &resolved, planner_columns,
                                  executor_columns)) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_SHAPE_MISMATCH);
    }

    uint16_t payload_version = copy_read_u16(copy_rows_data + 4);
    uint16_t payload_column_count = copy_read_u16(copy_rows_data + 6);
    if (payload_version != 1 || payload_column_count == 0 ||
        copy_rows_data_len < (uint64_t)COPY_ROWS_HEADER_BYTES + payload_column_count) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
    }
    if (statement.column_count == 0) {
        if (payload_column_count != resolved.column_count) {
            return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
        }
    } else if (payload_column_count != statement.column_count ||
               statement.column_count > resolved.column_count) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
    }
    if (resolved.column_count == 0 ||
        resolved.column_count > PRDB_SDK_SQL_MAX_RELATION_COLUMNS) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_EXECUTOR_ERROR);
    }
    /* How many rows we decode per inner pass depends on the actual column
     * count, not a fixed worst-case constant: the caller sizes
     * insert_values off its own (possibly approximate) idea of the column
     * count, so derive the real chunk size from what it actually gave us. */
    uint64_t copy_chunk_rows_64 = insert_value_capacity / resolved.column_count;
    if (copy_chunk_rows_64 == 0) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_EXECUTOR_ERROR);
    }
    uint32_t copy_chunk_rows = copy_chunk_rows_64 < PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS
        ? (uint32_t)copy_chunk_rows_64
        : PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS;

    uint32_t target_ordinals[PRDB_SDK_SQL_MAX_RELATION_COLUMNS];
    for (uint32_t source = 0; source < payload_column_count; ++source) {
        uint32_t target = source;
        if (statement.column_count != 0) {
            target = resolved.column_count;
            for (uint32_t ordinal = 0; ordinal < resolved.column_count; ++ordinal) {
                if (copy_span_matches_name(sql, statement.columns[source],
                                           executor_columns[ordinal].name,
                                           executor_columns[ordinal].name_len)) {
                    target = ordinal;
                    break;
                }
            }
            if (target == resolved.column_count) {
                return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
            }
            for (uint32_t previous = 0; previous < source; ++previous) {
                if (target_ordinals[previous] == target) {
                    return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
                }
            }
        }
        target_ordinals[source] = target;
    }

    uint64_t offset = (uint64_t)COPY_ROWS_HEADER_BYTES + payload_column_count;
    uint64_t frame_capacity = insert_request_capacity < PRDB_QUERY_MAX_IPC_REQUEST_BYTES
        ? insert_request_capacity
        : PRDB_QUERY_MAX_IPC_REQUEST_BYTES;
    /* Sized for the stage_inserts batching below, which caps each IPC call
     * at PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS rows -- matching both the wire
     * protocol's own per-message row cap (engine/src/executor_ipc.rs's
     * encode_mutation_batch/decode_mutation_batch MAX_ROWS) and
     * prdb_sdk_executor_stage_inserts_v1's row_count ceiling, so a whole
     * outer decode chunk fits in as few stage_inserts calls as the 1 MiB
     * frame size allows. */
    uint8_t row_handles[PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS * 16];
    uint32_t total_inserted = 0;
    while (offset < copy_rows_data_len) {
        uint32_t chunk_rows = 0;
        while (chunk_rows < copy_chunk_rows && offset < copy_rows_data_len) {
            if (offset + 4 > copy_rows_data_len) {
                return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
            }
            uint32_t row_len = copy_read_u32(copy_rows_data + offset);
            uint64_t row_start = offset + 4;
            uint64_t row_end = row_start + row_len;
            if (row_end > copy_rows_data_len || row_end < row_start) {
                return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
            }
            prdb_sdk_executor_insert_value_v1 *row_values =
                insert_values + (uint64_t)chunk_rows * resolved.column_count;
            for (uint32_t ordinal = 0; ordinal < resolved.column_count; ++ordinal) {
                row_values[ordinal].struct_size = sizeof(row_values[ordinal]);
                row_values[ordinal].abi_version = PRDB_SDK_EXECUTOR_ABI_V1_VERSION;
                row_values[ordinal].state = PRDB_SDK_EXECUTOR_INSERT_DEFAULT;
                row_values[ordinal].value = (prdb_sdk_value_v1){0};
            }
            uint64_t cell_offset = row_start;
            for (uint32_t column = 0; column < payload_column_count; ++column) {
                uint32_t target = target_ordinals[column];
                if (!copy_decode_cell(copy_rows_data, row_end, &cell_offset,
                                      &row_values[target])) {
                    return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
                }
            }
            if (cell_offset != row_end) {
                return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
            }
            offset = row_end;
            ++chunk_rows;
        }
        int32_t cancelled = 0;
        status = prdb_sdk_executor_check_cancelled_v1(host, &cancelled);
        if (status != PRDB_SDK_EXECUTOR_OK || cancelled) {
            return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_EXECUTOR_ERROR);
        }
        for (uint32_t first = 0; first < chunk_rows;) {
            uint64_t bytes = 4;
            uint32_t count = 0;
            while (first + count < chunk_rows &&
                   count < PRDB_SDK_SQL_COPY_MAX_CHUNK_ROWS) {
                uint64_t record_bytes = insert_batch_row_record_bytes(
                    insert_values + (uint64_t)(first + count) * resolved.column_count,
                    resolved.column_count);
                if (record_bytes == UINT64_MAX || record_bytes > UINT32_MAX ||
                    record_bytes > frame_capacity - bytes - 4) break;
                bytes += 4 + record_bytes;
                ++count;
            }
            if (count == 0) {
                return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_REQUEST_LIMIT);
            }
            status = prdb_sdk_executor_stage_inserts_v1(
                host, resolved.executor_handle,
                insert_values + (uint64_t)first * resolved.column_count,
                (uint16_t)count, (uint16_t)resolved.column_count,
                insert_request, insert_request_capacity, executor_response,
                executor_response_capacity, &executor_response_len, row_handles,
                sizeof(row_handles));
            if (status != PRDB_SDK_EXECUTOR_OK) {
                return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_EXECUTOR_ERROR);
            }
            first += count;
        }
        total_inserted += chunk_rows;
    }
    if (total_inserted == 0) {
        return copy_fail_statement(host_v3, PRDB_SDK_SQL_EXEC_BIND_ERROR);
    }
    *inserted_count_out = total_inserted;
    return PRDB_SDK_SQL_EXEC_OK;
}
