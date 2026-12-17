/* SPDX-License-Identifier: MIT */
#include "m1_button_mailbox.h"

static m1_button_mailbox_result result_with_outcome(int outcome)
{
    m1_button_mailbox_result result;
    result.outcome = outcome;
    result.query_status = 0;
    result.send_status = 0;
    result.consumed_fifo = 0;
    result.used_fallback = 0;
    result.payload[0] = 0;
    result.payload[1] = 0;
    result.payload[2] = 0;
    result.payload[3] = 0;
    return result;
}

int m1_button_mailbox_update_mode(uint8_t *mode, uint8_t byte2, uint8_t byte3)
{
    unsigned code;
    if (!mode) return M1_MAILBOX_BAD_ARGUMENT;
    if (byte2 & 0xf0u) return 0;
    code = ((unsigned)byte2 << 4) | byte3;
    if (code == 0xf4u) {
        *mode = 1;
        return 1;
    }
    if (code == 0x74u && *mode != 0) {
        *mode = 2;
        return 1;
    }
    return 0;
}

m1_button_mailbox_result m1_button_mailbox_step(
    m1_button_fifo *fifo, uint8_t *mode, const m1_button_mailbox_ops *ops)
{
    m1_button_mailbox_result result;
    m1_button_pop_result popped;
    uint32_t third_output = 0;
    int (*query)(void *, uint32_t *);
    int (*send)(void *, uint16_t, const uint8_t[4]);
    void (*notify)(void *);
    void *context;

    if (!fifo || !mode || !ops || !ops->query || !ops->send || !ops->notify)
        return result_with_outcome(M1_MAILBOX_BAD_ARGUMENT);
    if (fifo->count > M1_BUTTON_FIFO_CAPACITY)
        return result_with_outcome(M1_MAILBOX_CORRUPT_FIFO);
    result = result_with_outcome(M1_MAILBOX_SKIPPED_MODE);
    if (*mode == 0 || *mode > 2) return result;

    query = ops->query;
    send = ops->send;
    notify = ops->notify;
    context = ops->context;
    result.query_status = query(context, &third_output);
    if (result.query_status == 0 && third_output != 0) {
        result.outcome = M1_MAILBOX_BLOCKED_PENDING;
        return result;
    }
    if (fifo->count > M1_BUTTON_FIFO_CAPACITY) {
        result.outcome = M1_MAILBOX_CORRUPT_FIFO;
        return result;
    }
    if (fifo->count != 0) {
        popped = m1_button_fifo_pop(fifo);
        if (popped.status != M1_BUTTON_OK) {
            result.outcome = M1_MAILBOX_CORRUPT_FIFO;
            return result;
        }
        result.consumed_fifo = 1;
        result.payload[0] = popped.bytes[0];
        result.payload[1] = popped.bytes[1];
        result.payload[2] = popped.bytes[2];
        result.payload[3] = popped.bytes[3];
    } else if (*mode == 2) {
        result.used_fallback = 1;
        result.payload[0] = 1;
        result.payload[1] = 0x0f;
        result.payload[2] = 0;
        result.payload[3] = 0;
    } else {
        result.outcome = M1_MAILBOX_EMPTY;
        return result;
    }

    result.send_status = send(context, M1_BUTTON_MAILBOX_TAG, result.payload);
    notify(context);
    *mode = 0xff;
    result.outcome = result.send_status == 0 ? M1_MAILBOX_SENT
                                             : M1_MAILBOX_SEND_FAILED;
    return result;
}
