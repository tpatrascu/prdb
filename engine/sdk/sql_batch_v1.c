#include "prdb_sdk_sql_batch_v1.h"

#include <stdlib.h>
#include <string.h>

typedef struct batch_host_context {
    const prdb_host_api_v1 *base;
    uint16_t statement_ordinal;
    int failure_latched;
} batch_host_context;

static uint16_t read_u16_be(const uint8_t *bytes) {
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static uint32_t read_u32_be(const uint8_t *bytes) {
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | bytes[3];
}

static void write_u16_be(uint8_t *bytes, uint16_t value) {
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static void write_u32_be(uint8_t *bytes, uint32_t value) {
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static int32_t latch_failure(batch_host_context *context, uint32_t reason) {
    if (context == NULL || context->base == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    context->failure_latched = 1;
    if (context->base->statement_failure != NULL) {
        (void)context->base->statement_failure(context->base->context, reason);
    }
    return PRDB_QUERY_CALLBACK_IO_ERROR;
}

static int32_t forward_executor_request(
    void *opaque, uint16_t operation, const uint8_t *request,
    uint64_t request_len, uint8_t *response, uint64_t response_capacity,
    uint64_t *response_len) {
    batch_host_context *context = (batch_host_context *)opaque;
    if (context == NULL || context->base == NULL ||
        context->base->executor_request == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    return context->base->executor_request(
        context->base->context, operation, request, request_len, response,
        response_capacity, response_len);
}

static int32_t forward_planner_request(
    void *opaque, uint16_t operation, const uint8_t *request,
    uint64_t request_len, uint8_t *response, uint64_t response_capacity,
    uint64_t *response_len) {
    batch_host_context *context = (batch_host_context *)opaque;
    if (context == NULL || context->base == NULL ||
        context->base->planner_request == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    return context->base->planner_request(
        context->base->context, operation, request, request_len, response,
        response_capacity, response_len);
}

static int32_t emit_record(batch_host_context *context, uint8_t event,
                           const uint8_t *payload, uint64_t payload_len) {
    uint8_t header[PRDB_SDK_SQL_BATCH_RESULT_HEADER_BYTES] = {
        'S', 'Q', 'L', 'B', 1, event, 0, 0, 0, 0, 0, 0};
    if (context == NULL || context->base == NULL ||
        context->base->write_result == NULL || payload_len > UINT32_MAX ||
        (payload_len != 0 && payload == NULL)) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    write_u16_be(header + 6, context->statement_ordinal);
    write_u32_be(header + 8, (uint32_t)payload_len);
    if (payload_len == 0) {
        return context->base->write_result(context->base->context, header,
                                           sizeof(header));
    }
    uint64_t total_len = sizeof(header) + payload_len;
    if (total_len <= 4096) {
        uint8_t buf[4096];
        memcpy(buf, header, sizeof(header));
        memcpy(buf + sizeof(header), payload, (size_t)payload_len);
        return context->base->write_result(context->base->context, buf,
                                           total_len);
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)total_len);
    if (buf == NULL) return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    memcpy(buf, header, sizeof(header));
    memcpy(buf + sizeof(header), payload, (size_t)payload_len);
    int32_t status =
        context->base->write_result(context->base->context, buf, total_len);
    free(buf);
    return status;
}

static int32_t frame_result(void *opaque, const uint8_t *bytes,
                            uint64_t bytes_len) {
    batch_host_context *context = (batch_host_context *)opaque;
    int32_t status = emit_record(context, PRDB_SDK_SQL_BATCH_EVENT_DATA,
                                 bytes, bytes_len);
    if (status != 0) {
        return latch_failure(context, PRDB_QUERY_STATEMENT_FAILURE_SQL);
    }
    return 0;
}

static int32_t forward_statement_failure(void *opaque, uint32_t reason) {
    batch_host_context *context = (batch_host_context *)opaque;
    if (context == NULL || context->base == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    if (context->failure_latched) return 0;
    context->failure_latched = 1;
    if (context->base->statement_failure == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    return context->base->statement_failure(context->base->context, reason);
}

static int32_t forward_optimizer_request(
    void *opaque, uint16_t operation, const uint8_t *request,
    uint64_t request_len, uint8_t *response, uint64_t response_capacity,
    uint64_t *response_len) {
    batch_host_context *context = (batch_host_context *)opaque;
    if (context == NULL || context->base == NULL ||
        context->base->optimizer_request == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    return context->base->optimizer_request(
        context->base->context, operation, request, request_len, response,
        response_capacity, response_len);
}

static int32_t forward_spill_request(
    void *opaque, uint16_t operation, const uint8_t *request,
    uint64_t request_len, uint8_t *response, uint64_t response_capacity,
    uint64_t *response_len) {
    batch_host_context *context = (batch_host_context *)opaque;
    if (context == NULL || context->base == NULL ||
        context->base->spill_request == NULL) {
        return PRDB_QUERY_CALLBACK_INVALID_ARGUMENT;
    }
    return context->base->spill_request(
        context->base->context, operation, request, request_len, response,
        response_capacity, response_len);
}

static prdb_host_api_v1 wrap_host(batch_host_context *context) {
    prdb_host_api_v1 host = {0};
    host.struct_size = sizeof(host);
    host.abi_version = PRDB_QUERY_ABI_VERSION;
    host.context = context;
    host.executor_request = forward_executor_request;
    host.planner_request = forward_planner_request;
    host.write_result = frame_result;
    host.statement_failure = forward_statement_failure;
    if (context != NULL && context->base != NULL &&
        context->base->optimizer_request != NULL) {
        host.optimizer_request = forward_optimizer_request;
    }
    if (context != NULL && context->base != NULL &&
        context->base->spill_request != NULL) {
        host.spill_request = forward_spill_request;
    }
    return host;
}

int32_t prdb_sdk_sql_run_batch_v1(
    const prdb_host_api_v1 *host, const prdb_invocation_v1 *invocation,
    prdb_sdk_sql_batch_statement_runner_v1_fn run_statement) {
    uint64_t package_bytes = 0;
    uint32_t schema_len;
    uint32_t statement_count;
    const uint8_t *schema;
    const uint8_t *sql_data;
    uint64_t sql_data_len;
    uint64_t offset;
    uint64_t statements_start;
    prdb_host_api_v1 wrapped_host;
    batch_host_context context;
    if (host == NULL || host->struct_size < sizeof(*host) ||
        host->abi_version != PRDB_QUERY_ABI_VERSION ||
        host->statement_failure == NULL || host->write_result == NULL ||
        invocation == NULL || invocation->struct_size < sizeof(*invocation) ||
        invocation->abi_version != PRDB_QUERY_ABI_VERSION ||
        run_statement == NULL) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }
    if ((invocation->parameters_len != 0 && invocation->parameters == NULL)) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }
    if (invocation->parameters_len > PRDB_SDK_SQL_BATCH_MAX_PARAMETER_BYTES) {
        return PRDB_SDK_SQL_BATCH_LIMIT_EXCEEDED;
    }
    sql_data = invocation->sql_data;
    sql_data_len = invocation->sql_data_len;
    if (sql_data == NULL || sql_data_len < 8) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }
    if (sql_data_len > PRDB_QUERY_MAX_SQL_DATA_BYTES) {
        return PRDB_SDK_SQL_BATCH_LIMIT_EXCEEDED;
    }
    if (memcmp(sql_data, "PSQ1", 4) != 0) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }
    schema_len = read_u16_be(sql_data + 4);
    statement_count = read_u16_be(sql_data + 6);
    if (schema_len == 0 || schema_len > 128 || statement_count == 0) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }
    if (statement_count > PRDB_SDK_SQL_BATCH_MAX_STATEMENTS) {
        return PRDB_SDK_SQL_BATCH_LIMIT_EXCEEDED;
    }
    if (sql_data_len - 8 < schema_len) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }
    schema = sql_data + 8;
    statements_start = 8 + (uint64_t)schema_len;
    offset = statements_start;
    for (uint32_t index = 0; index < statement_count; ++index) {
        uint8_t has_parameters;
        uint32_t sql_len;
        uint64_t stmt_param_len;
        if (sql_data_len - offset < 8) {
            return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
        }
        has_parameters = sql_data[offset];
        if ((has_parameters != 0 && has_parameters != 1) ||
            sql_data[offset + 1] != 0 || sql_data[offset + 2] != 0 ||
            sql_data[offset + 3] != 0) {
            return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
        }
        sql_len = read_u32_be(sql_data + offset + 4);
        offset += 8;
        if (sql_len == 0 || sql_data_len - offset < sql_len) {
            return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
        }
        if (sql_len > PRDB_SDK_SQL_BATCH_MAX_STATEMENT_BYTES ||
            sql_len > PRDB_SDK_SQL_BATCH_MAX_PACKAGE_BYTES - package_bytes) {
            return PRDB_SDK_SQL_BATCH_LIMIT_EXCEEDED;
        }
        package_bytes += sql_len;
        stmt_param_len = has_parameters ? invocation->parameters_len : 0;
        if (stmt_param_len > PRDB_SDK_SQL_BATCH_MAX_PACKAGE_BYTES - package_bytes) {
            return PRDB_SDK_SQL_BATCH_LIMIT_EXCEEDED;
        }
        package_bytes += stmt_param_len;
        offset += sql_len;
    }
    if (offset != sql_data_len) {
        return PRDB_SDK_SQL_BATCH_INVALID_ARGUMENT;
    }

    context.base = host;
    context.statement_ordinal = 0;
    context.failure_latched = 0;
    wrapped_host = wrap_host(&context);
    offset = statements_start;
    for (uint32_t index = 0; index < statement_count; ++index) {
        uint8_t failure_status[4];
        uint8_t has_parameters = sql_data[offset];
        uint32_t sql_len = read_u32_be(sql_data + offset + 4);
        prdb_sdk_sql_batch_statement_v1 statement;
        int32_t status;
        offset += 8;
        statement.sql = sql_data + offset;
        statement.sql_len = sql_len;
        statement.parameters = has_parameters ? invocation->parameters : NULL;
        statement.parameters_len =
            has_parameters ? invocation->parameters_len : 0;
        statement.copy_rows_data = invocation->copy_rows_data;
        statement.copy_rows_data_len = invocation->copy_rows_data_len;
        offset += sql_len;

        context.statement_ordinal = (uint16_t)index;
        if (emit_record(&context, PRDB_SDK_SQL_BATCH_EVENT_START, NULL, 0) != 0) {
            return latch_failure(&context, PRDB_QUERY_STATEMENT_FAILURE_SQL);
        }
        context.failure_latched = 0;
        status = run_statement(&wrapped_host, schema, schema_len, &statement);
        if (status != 0 || context.failure_latched) {
            write_u32_be(failure_status, (uint32_t)(status == 0
                                                        ? PRDB_SDK_SQL_BATCH_STATEMENT_FAILED
                                                        : status));
            (void)emit_record(&context, PRDB_SDK_SQL_BATCH_EVENT_FAILED,
                              failure_status, sizeof(failure_status));
            if (!context.failure_latched) {
                (void)latch_failure(&context,
                                    PRDB_QUERY_STATEMENT_FAILURE_SQL);
            }
            return PRDB_SDK_SQL_BATCH_STATEMENT_FAILED;
        }
        if (emit_record(&context, PRDB_SDK_SQL_BATCH_EVENT_COMPLETE, NULL, 0) != 0) {
            return latch_failure(&context, PRDB_QUERY_STATEMENT_FAILURE_SQL);
        }
    }
    return PRDB_SDK_SQL_BATCH_OK;
}
