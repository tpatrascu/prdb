#include "prdb_sdk_sql_exec_v1.h"
#include "prdb_sdk_sql_copy_v1.h"
#include "prdb_query_abi_payload_codecs.h"

#include <assert.h>
#include <string.h>

typedef struct decoded_cell {
    uint8_t state;
    uint32_t type_code;
    uint32_t value;
    uint8_t has_value;
} decoded_cell;

typedef struct mock_host {
    const uint8_t *planner;
    uint64_t planner_len;
    const uint8_t *executor;
    uint64_t executor_len;
    uint32_t planner_calls;
    uint32_t executor_calls;
    uint32_t stage_inserts_calls;
    uint32_t statement_failed;
    decoded_cell captured_cells[200];
    uint32_t captured_cell_count;
} mock_host;

static void put_u16(uint8_t *p, uint32_t *offset, uint16_t value) {
    p[(*offset)++] = (uint8_t)(value >> 8);
    p[(*offset)++] = (uint8_t)value;
}

static void put_u32(uint8_t *p, uint32_t *offset, uint32_t value) {
    p[(*offset)++] = (uint8_t)(value >> 24);
    p[(*offset)++] = (uint8_t)(value >> 16);
    p[(*offset)++] = (uint8_t)(value >> 8);
    p[(*offset)++] = (uint8_t)value;
}

static void put_name(uint8_t *p, uint32_t *offset, const char *name) {
    uint16_t length = (uint16_t)strlen(name);
    put_u16(p, offset, length);
    memcpy(p + *offset, name, length);
    *offset += length;
}

/* A single-column ("id" INTEGER) relation named "widgets", matching the
 * wire shape prdb_sdk_planner_describe_relation_v1/
 * prdb_sdk_executor_resolve_relation_v1 produce. handle_kind must be 6 for
 * the executor variant: prdb_sdk_executor_stage_inserts_v1 requires
 * relation_handle[0] == 6. */
static uint32_t make_relation(uint8_t *p, uint8_t handle_kind,
                              uint8_t handle_fill) {
    uint32_t offset = 0;
    put_u16(p, &offset, 1);
    p[offset++] = 0;
    memset(p + offset, 0x11, 16); offset += 16;
    p[offset++] = handle_kind;
    memset(p + offset, handle_fill, 15); offset += 15;
    put_name(p, &offset, "widgets");
    put_u16(p, &offset, 1);
    memset(p + offset, 0x33, 16); offset += 16;
    put_u32(p, &offset, 0);
    p[offset++] = 1;
    p[offset++] = PRDB_SDK_VALUE_TYPE_INTEGER;
    p[offset++] = 0; p[offset++] = 0; p[offset++] = 0; p[offset++] = 0;
    put_name(p, &offset, "id");
    return offset;
}

static int32_t statement_failure(void *context, uint32_t reason) {
    (void)reason;
    mock_host *mock = (mock_host *)context;
    ++mock->statement_failed;
    return PRDB_QUERY_CALLBACK_OK;
}

static int32_t planner_request(void *context, uint16_t operation,
                               const uint8_t *request, uint64_t request_len,
                               uint8_t *response, uint64_t capacity,
                               uint64_t *response_len) {
    static const uint8_t expected[] = {
        0, 1, 0, 3, 0, 7, 'a', 'p', 'p', 'w', 'i', 'd', 'g', 'e', 't', 's'};
    mock_host *mock = (mock_host *)context;
    assert(operation == PRDB_SDK_PLANNER_OP_DESCRIBE_RELATION);
    assert(request_len == sizeof(expected));
    assert(memcmp(request, expected, sizeof(expected)) == 0);
    assert(mock->planner_len <= capacity);
    memcpy(response, mock->planner, mock->planner_len);
    *response_len = mock->planner_len;
    ++mock->planner_calls;
    return PRDB_QUERY_CALLBACK_OK;
}

static int32_t executor_request(void *context, uint16_t operation,
                                const uint8_t *request, uint64_t request_len,
                                uint8_t *response, uint64_t capacity,
                                uint64_t *response_len) {
    static const uint8_t expected[] = {
        0, 1, 0, 3, 0, 7, 'a', 'p', 'p', 'w', 'i', 'd', 'g', 'e', 't', 's'};
    mock_host *mock = (mock_host *)context;
    ++mock->executor_calls;
    if (operation == PRDB_SDK_EXECUTOR_OP_CHECK_CANCELLATION) {
        uint8_t reply[] = {0, 1, 0};
        assert(request_len == 0 && sizeof(reply) <= capacity);
        memcpy(response, reply, sizeof(reply));
        *response_len = sizeof(reply);
        return PRDB_QUERY_CALLBACK_OK;
    }
    if (operation == PRDB_SDK_EXECUTOR_OP_RESOLVE_RELATION) {
        assert(request_len == sizeof(expected));
        assert(memcmp(request, expected, sizeof(expected)) == 0);
        assert(mock->executor_len <= capacity);
        memcpy(response, mock->executor, mock->executor_len);
        *response_len = mock->executor_len;
        return PRDB_QUERY_CALLBACK_OK;
    }
    if (operation == PRDB_SDK_EXECUTOR_OP_STAGE_INSERTS) {
        ++mock->stage_inserts_calls;
        assert(request_len >= 4 && request[0] == 0 && request[1] == 1);
        uint32_t count = ((uint32_t)request[2] << 8) | request[3];
        uint64_t offset = 4;
        assert(count > 0);
        for (uint32_t row = 0; row < count; ++row) {
            uint32_t body_len = ((uint32_t)request[offset] << 24) |
                ((uint32_t)request[offset + 1] << 16) |
                ((uint32_t)request[offset + 2] << 8) | request[offset + 3];
            offset += 4;
            uint64_t cell_offset = offset + PRDB_EXECUTOR_STAGE_INSERT_REQUEST_HEADER_BYTES;
            uint8_t state;
            assert(prdb_decode_mutation_cell_tag_record(
                request + cell_offset, PRDB_MUTATION_CELL_TAG_RECORD_HEADER_BYTES,
                &state));
            cell_offset += PRDB_MUTATION_CELL_TAG_RECORD_HEADER_BYTES;
            decoded_cell *cell = &mock->captured_cells[mock->captured_cell_count++];
            cell->state = state;
            cell->has_value = 0;
            if (state == 0) {
                uint8_t type_code;
                uint32_t value_length;
                assert(prdb_decode_scalar_value_record(
                    request + cell_offset, PRDB_SCALAR_VALUE_RECORD_HEADER_BYTES,
                    &type_code, &value_length));
                cell_offset += PRDB_SCALAR_VALUE_RECORD_HEADER_BYTES;
                assert(value_length == 4);
                cell->type_code = type_code;
                cell->value = ((uint32_t)request[cell_offset] << 24) |
                    ((uint32_t)request[cell_offset + 1] << 16) |
                    ((uint32_t)request[cell_offset + 2] << 8) |
                    request[cell_offset + 3];
                cell->has_value = 1;
            }
            offset += body_len;
        }
        assert(offset == request_len);
        response[0] = 0; response[1] = 1;
        response[2] = (uint8_t)(count >> 8); response[3] = (uint8_t)count;
        for (uint32_t row = 0; row < count; ++row) {
            response[4 + row * 16] = PRDB_SDK_BATCH_ROW_TOKEN_KIND;
            memset(response + 4 + row * 16 + 1, (int)(row + 1), 15);
        }
        *response_len = 4 + (uint64_t)count * 16;
        return PRDB_QUERY_CALLBACK_OK;
    }
    return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
}

/* Build a CPY1 payload (see engine/src/copy_rows.rs) for `row_count` rows
 * of one column each, big-endian throughout. */
static uint64_t make_copy_rows_payload(uint8_t *p, const uint8_t *row_kinds,
                                       const uint32_t *row_values,
                                       uint32_t row_count) {
    uint64_t offset = 0;
    memcpy(p, "CPY1", 4);
    offset += 4;
    p[offset++] = 0; p[offset++] = 1; /* format version */
    p[offset++] = 0; p[offset++] = 1; /* column_count */
    p[offset++] = PRDB_SDK_VALUE_TYPE_INTEGER; /* column type tag */
    for (uint32_t row = 0; row < row_count; ++row) {
        uint64_t row_len_offset = offset;
        offset += 4;
        uint64_t row_start = offset;
        if (row_kinds[row] == 2) {
            prdb_encode_mutation_cell_tag_record(p + offset, 2);
            offset += 1;
        } else if (row_kinds[row] == 1) {
            prdb_encode_mutation_cell_tag_record(p + offset, 1);
            offset += 1;
        } else {
            prdb_encode_mutation_cell_tag_record(p + offset, 0);
            offset += 1;
            uint8_t header[5];
            prdb_encode_scalar_value_record(header, PRDB_SDK_VALUE_TYPE_INTEGER, 4);
            memcpy(p + offset, header, 5);
            offset += 5;
            uint32_t value = row_values[row];
            p[offset] = (uint8_t)(value >> 24);
            p[offset + 1] = (uint8_t)(value >> 16);
            p[offset + 2] = (uint8_t)(value >> 8);
            p[offset + 3] = (uint8_t)value;
            offset += 4;
        }
        uint32_t row_len = (uint32_t)(offset - row_start);
        p[row_len_offset] = (uint8_t)(row_len >> 24);
        p[row_len_offset + 1] = (uint8_t)(row_len >> 16);
        p[row_len_offset + 2] = (uint8_t)(row_len >> 8);
        p[row_len_offset + 3] = (uint8_t)row_len;
    }
    return offset;
}

int main(void) {
    static const uint8_t schema[] = "app";
    static const uint8_t copy_sql[] = "COPY widgets FROM BINARY";
    static const uint8_t copy_sql_wrong_shape[] = "COPY widgets (id, extra) FROM BINARY";
    mock_host mock = {0};
    prdb_host_api_v1 host = {0};
    host.struct_size = sizeof(host);
    host.abi_version = PRDB_QUERY_ABI_VERSION;
    host.context = &mock;
    host.executor_request = executor_request;
    host.planner_request = planner_request;
    host.statement_failure = statement_failure;

    uint8_t planner_payload[128];
    uint8_t executor_payload[128];
    mock.planner_len = make_relation(planner_payload, PRDB_SDK_PLANNER_TABLE_HANDLE_KIND, 0x99);
    mock.executor_len = make_relation(executor_payload, 6, 0x22);
    mock.planner = planner_payload;
    mock.executor = executor_payload;

    uint8_t planner_response[1024];
    uint8_t executor_response[1024];
    uint8_t insert_request[65536];
    static prdb_sdk_sql_column_shape_v1 planner_columns[8];
    static prdb_sdk_sql_column_shape_v1 executor_columns[8];
    static prdb_sdk_executor_insert_value_v1 insert_values[128 * 8];

    uint8_t row_kinds[3] = {0, 1, 2};
    uint32_t row_values[3] = {100, 0, 0};
    uint8_t copy_rows_payload[256];
    uint64_t copy_rows_len =
        make_copy_rows_payload(copy_rows_payload, row_kinds, row_values, 3);

    uint32_t inserted_count = 0;
    int32_t status = prdb_sdk_sql_execute_copy_v1(
        &host, schema, sizeof(schema) - 1, copy_sql, sizeof(copy_sql) - 1,
        copy_rows_payload, copy_rows_len, planner_response,
        sizeof(planner_response), executor_response, sizeof(executor_response),
        insert_request, sizeof(insert_request), planner_columns, 8,
        executor_columns, 8, insert_values, 128 * 8, &inserted_count);
    assert(status == PRDB_SDK_SQL_EXEC_OK);
    assert(inserted_count == 3);
    assert(mock.planner_calls == 1 && mock.executor_calls == 3);
    assert(mock.stage_inserts_calls == 1);
    assert(mock.statement_failed == 0);
    assert(mock.captured_cell_count == 3);
    assert(mock.captured_cells[0].state == 0 &&
           mock.captured_cells[0].has_value == 1 &&
           mock.captured_cells[0].type_code == PRDB_SDK_VALUE_TYPE_INTEGER &&
           mock.captured_cells[0].value == 100);
    assert(mock.captured_cells[1].state == 1 && mock.captured_cells[1].has_value == 0);
    assert(mock.captured_cells[2].state == 2 && mock.captured_cells[2].has_value == 0);

    /* Corrupted CPY1 payload (truncated row) is rejected without staging
     * anything. */
    mock.planner_calls = 0;
    mock.executor_calls = 0;
    mock.stage_inserts_calls = 0;
    mock.statement_failed = 0;
    mock.captured_cell_count = 0;
    inserted_count = UINT32_C(0xdead);
    uint8_t truncated_payload[256];
    uint64_t truncated_len =
        make_copy_rows_payload(truncated_payload, row_kinds, row_values, 3) - 1;
    status = prdb_sdk_sql_execute_copy_v1(
        &host, schema, sizeof(schema) - 1, copy_sql, sizeof(copy_sql) - 1,
        truncated_payload, truncated_len, planner_response,
        sizeof(planner_response), executor_response, sizeof(executor_response),
        insert_request, sizeof(insert_request), planner_columns, 8,
        executor_columns, 8, insert_values, 128 * 8, &inserted_count);
    assert(status == PRDB_SDK_SQL_EXEC_BIND_ERROR);
    assert(inserted_count == UINT32_C(0xdead));
    assert(mock.stage_inserts_calls == 0);
    assert(mock.statement_failed == 1);

    /* Payload column count disagreeing with the resolved relation's column
     * count is rejected before any staging. */
    mock.planner_calls = 0;
    mock.executor_calls = 0;
    mock.statement_failed = 0;
    inserted_count = UINT32_C(0xbeef);
    status = prdb_sdk_sql_execute_copy_v1(
        &host, schema, sizeof(schema) - 1, copy_sql_wrong_shape,
        sizeof(copy_sql_wrong_shape) - 1, copy_rows_payload, copy_rows_len,
        planner_response, sizeof(planner_response), executor_response,
        sizeof(executor_response), insert_request, sizeof(insert_request),
        planner_columns, 8, executor_columns, 8, insert_values, 128 * 8,
        &inserted_count);
    assert(status == PRDB_SDK_SQL_EXEC_BIND_ERROR);
    assert(inserted_count == UINT32_C(0xbeef));
    assert(mock.statement_failed == 1);

    /* Bad magic is rejected immediately. */
    mock.statement_failed = 0;
    static const uint8_t bad_magic[] = {'X', 'X', 'X', 'X', 0, 1, 0, 1, 0};
    inserted_count = UINT32_C(0xf00d);
    status = prdb_sdk_sql_execute_copy_v1(
        &host, schema, sizeof(schema) - 1, copy_sql, sizeof(copy_sql) - 1,
        bad_magic, sizeof(bad_magic), planner_response, sizeof(planner_response),
        executor_response, sizeof(executor_response), insert_request,
        sizeof(insert_request), planner_columns, 8, executor_columns, 8,
        insert_values, 128 * 8, &inserted_count);
    assert(status == PRDB_SDK_SQL_EXEC_BIND_ERROR);
    assert(inserted_count == UINT32_C(0xf00d));
    assert(mock.statement_failed == 1);

    /* The internal decode-chunk size scales with the capacity the caller
     * actually hands in, rather than a fixed small constant: a capacity of
     * 50 cells (1 column) for 120 rows must decode/stage in passes of 50,
     * 50, 20 -- three stage_inserts calls, not the four a hardcoded 32-row
     * chunk would require, and not the one call a 4096-row chunk would
     * produce if capacity were ignored. */
    mock.planner_calls = 0;
    mock.executor_calls = 0;
    mock.stage_inserts_calls = 0;
    mock.statement_failed = 0;
    mock.captured_cell_count = 0;
    static uint8_t many_row_kinds[120];
    static uint32_t many_row_values[120];
    for (uint32_t row = 0; row < 120; ++row) {
        many_row_kinds[row] = 0;
        many_row_values[row] = row;
    }
    static uint8_t many_rows_payload[4096];
    uint64_t many_rows_len = make_copy_rows_payload(
        many_rows_payload, many_row_kinds, many_row_values, 120);
    static prdb_sdk_executor_insert_value_v1 small_insert_values[50];
    inserted_count = 0;
    status = prdb_sdk_sql_execute_copy_v1(
        &host, schema, sizeof(schema) - 1, copy_sql, sizeof(copy_sql) - 1,
        many_rows_payload, many_rows_len, planner_response,
        sizeof(planner_response), executor_response, sizeof(executor_response),
        insert_request, sizeof(insert_request), planner_columns, 8,
        executor_columns, 8, small_insert_values, 50, &inserted_count);
    assert(status == PRDB_SDK_SQL_EXEC_OK);
    assert(inserted_count == 120);
    assert(mock.stage_inserts_calls == 3);
    assert(mock.statement_failed == 0);
    assert(mock.captured_cell_count == 120);
    for (uint32_t row = 0; row < 120; ++row) {
        assert(mock.captured_cells[row].has_value == 1 &&
               mock.captured_cells[row].value == row);
    }

    return 0;
}
