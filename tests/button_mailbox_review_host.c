/* SPDX-License-Identifier: MIT */
/* Independent finite-state oracle for the open mailbox adapter, not firmware. */
#include "m1_button_mailbox.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct review_fixture {
    m1_button_fifo *fifo;
    uint8_t *mode;
    int query_status;
    uint32_t third_output;
    int send_status;
    int mode_change; /* -1 means leave unchanged. */
    int corrupt_after_query;
    unsigned query_calls;
    unsigned send_calls;
    unsigned notify_calls;
    unsigned count_at_send;
    uint16_t tag_at_send;
    uint8_t payload_at_send[4];
    char order[4];
    unsigned order_length;
} review_fixture;

static int review_query(void *context, uint32_t *third_output)
{
    review_fixture *f = context;
    f->order[f->order_length++] = 'Q';
    ++f->query_calls;
    *third_output = f->third_output;
    if (f->mode_change >= 0) *f->mode = (uint8_t)f->mode_change;
    if (f->corrupt_after_query)
        f->fifo->count = M1_BUTTON_FIFO_CAPACITY + 1u;
    return f->query_status;
}

static int review_send(void *context, uint16_t tag, const uint8_t payload[4])
{
    review_fixture *f = context;
    f->order[f->order_length++] = 'S';
    ++f->send_calls;
    f->count_at_send = f->fifo->count;
    f->tag_at_send = tag;
    memcpy(f->payload_at_send, payload, 4);
    return f->send_status;
}

static void review_notify(void *context)
{
    review_fixture *f = context;
    f->order[f->order_length++] = 'N';
    ++f->notify_calls;
    *f->mode = 7; /* The adapter's final write must follow this callback. */
}

static uint8_t pattern(unsigned slot, unsigned byte)
{
    return (uint8_t)(slot * 37u + byte * 19u + 3u);
}

static void fill_fifo(m1_button_fifo *fifo, unsigned count)
{
    unsigned i, j;
    memset(fifo, 0, sizeof *fifo);
    fifo->count = count;
    for (i = 0; i < count; ++i)
        for (j = 0; j < 4; ++j)
            fifo->bytes[i][j] = pattern(i, j);
}

static void check_case(unsigned initial_mode, unsigned count, int query_status,
                       unsigned third, int send_status, int mode_change)
{
    m1_button_fifo fifo;
    uint8_t mode = (uint8_t)initial_mode;
    review_fixture f;
    m1_button_mailbox_ops ops;
    m1_button_mailbox_result got;
    int active, blocked, transmit, expected_outcome;
    unsigned i, j;
    const char *expected_order;
    uint8_t expected_payload[4];

    fill_fifo(&fifo, count);
    memset(&f, 0, sizeof f);
    f.fifo = &fifo;
    f.mode = &mode;
    f.query_status = query_status;
    f.third_output = third;
    f.send_status = send_status;
    f.mode_change = mode_change;
    ops.query = review_query;
    ops.send = review_send;
    ops.notify = review_notify;
    ops.context = &f;

    /* The oracle uses a state table: only the post-query mode chooses fallback.
     * It does not call any adapter helper or inspect the adapter's result.
     */
    active = initial_mode == 1u || initial_mode == 2u;
    blocked = active && query_status == 0 && third != 0u;
    transmit = active && !blocked &&
               (count != 0u || (mode_change >= 0 ? mode_change :
                                  (int)initial_mode) == 2);
    if (!active) expected_outcome = M1_MAILBOX_SKIPPED_MODE;
    else if (blocked) expected_outcome = M1_MAILBOX_BLOCKED_PENDING;
    else if (!transmit) expected_outcome = M1_MAILBOX_EMPTY;
    else expected_outcome = send_status == 0 ? M1_MAILBOX_SENT :
                                                M1_MAILBOX_SEND_FAILED;
    expected_order = !active ? "" : transmit ? "QSN" : "Q";
    for (j = 0; j < 4; ++j)
        expected_payload[j] = count != 0u ? pattern(0, j) :
                              (uint8_t)(j == 0 ? 1 : j == 1 ? 15 : 0);

    got = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(got.outcome == expected_outcome);
    assert(f.order_length == strlen(expected_order));
    assert(memcmp(f.order, expected_order, f.order_length) == 0);
    assert(f.query_calls == (unsigned)active);
    assert(f.send_calls == (unsigned)transmit);
    assert(f.notify_calls == (unsigned)transmit);
    assert(got.query_status == (active ? query_status : 0));
    assert(got.send_status == (transmit ? send_status : 0));
    assert(got.consumed_fifo == (unsigned)(transmit && count != 0u));
    assert(got.used_fallback == (unsigned)(transmit && count == 0u));
    if (transmit) {
        assert(mode == 0xff);
        assert(f.tag_at_send == M1_BUTTON_MAILBOX_TAG);
        assert(f.count_at_send == count - (count != 0u));
        assert(memcmp(f.payload_at_send, expected_payload, 4) == 0);
        assert(memcmp(got.payload, expected_payload, 4) == 0);
    } else {
        assert(mode == (uint8_t)(active && mode_change >= 0 ?
                                 mode_change : initial_mode));
        assert(memcmp(got.payload, (uint8_t[4]){0, 0, 0, 0}, 4) == 0);
    }
    assert(fifo.count == count - (unsigned)(transmit && count != 0u));
    for (i = 0; i < fifo.count; ++i)
        for (j = 0; j < 4; ++j)
            assert(fifo.bytes[i][j] ==
                   pattern(i + (unsigned)(transmit && count != 0u), j));
}

static void check_mode_truth_table(void)
{
    static const uint8_t before[] = {0, 1, 2, 0xff};
    unsigned k, b2, b3;
    for (k = 0; k < sizeof before; ++k)
        for (b2 = 0; b2 < 256u; ++b2)
            for (b3 = 0; b3 < 256u; ++b3) {
                uint8_t mode = before[k];
                unsigned high_nibble = b2 | (b3 >> 4);
                unsigned low_nibble = b3 & 15u;
                int expected_write = 0;
                uint8_t expected_mode = before[k];
                if (b2 < 16u && low_nibble == 4u && high_nibble == 15u) {
                    expected_mode = 1;
                    expected_write = 1;
                } else if (b2 < 16u && low_nibble == 4u &&
                           high_nibble == 7u && mode != 0) {
                    expected_mode = 2;
                    expected_write = 1;
                }
                assert(m1_button_mailbox_update_mode(&mode, (uint8_t)b2,
                                                     (uint8_t)b3) ==
                       expected_write);
                assert(mode == expected_mode);
            }
}

static void check_query_corrupts_fifo(void)
{
    m1_button_fifo fifo;
    uint8_t mode = 1;
    review_fixture f;
    m1_button_mailbox_ops ops;
    m1_button_mailbox_result got;
    fill_fifo(&fifo, 0);
    memset(&f, 0, sizeof f);
    f.fifo = &fifo;
    f.mode = &mode;
    f.mode_change = -1;
    f.corrupt_after_query = 1;
    ops.query = review_query;
    ops.send = review_send;
    ops.notify = review_notify;
    ops.context = &f;
    got = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(got.outcome == M1_MAILBOX_CORRUPT_FIFO);
    assert(got.query_status == 0 && got.send_status == 0);
    assert(f.order_length == 1 && f.order[0] == 'Q');
    assert(f.send_calls == 0 && f.notify_calls == 0 && mode == 1);
}

int main(void)
{
    static const unsigned modes[] = {0, 1, 2, 3, 0xff};
    static const unsigned counts[] = {0, 1, 2, 64};
    static const int query_statuses[] = {0, -18};
    static const unsigned third_outputs[] = {0, 1};
    static const int send_statuses[] = {0, -34};
    static const int mode_changes[] = {-1, 0, 2};
    unsigned a, b, c, d, e, f, matrix_count = 0;
    check_mode_truth_table();
    for (a = 0; a < sizeof modes / sizeof modes[0]; ++a)
        for (b = 0; b < sizeof counts / sizeof counts[0]; ++b)
            for (c = 0; c < sizeof query_statuses / sizeof query_statuses[0]; ++c)
                for (d = 0; d < sizeof third_outputs / sizeof third_outputs[0]; ++d)
                    for (e = 0; e < sizeof send_statuses / sizeof send_statuses[0]; ++e)
                        for (f = 0; f < sizeof mode_changes /
                                         sizeof mode_changes[0]; ++f) {
                            check_case(modes[a], counts[b], query_statuses[c],
                                       third_outputs[d], send_statuses[e],
                                       mode_changes[f]);
                            ++matrix_count;
                        }
    check_query_corrupts_fifo();
    assert(matrix_count == 480);
    puts("{\"status\":\"passed\",\"mode_inputs\":262144,\"matrix_cases\":480,\"mutation_cases\":1}");
    return 0;
}
