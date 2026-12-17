/* SPDX-License-Identifier: MIT */
#include "m1_button_mailbox.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct fixture {
    int query_status;
    uint32_t third_output;
    int send_status;
    unsigned query_calls;
    unsigned send_calls;
    unsigned notify_calls;
    unsigned fifo_count_at_send;
    uint16_t tag;
    uint8_t payload[4];
    uint8_t *mode;
    uint8_t mode_on_query;
    uint8_t change_mode_on_query;
    m1_button_fifo *fifo;
    char order[8];
    unsigned order_count;
} fixture;

static int query(void *context, uint32_t *third_output)
{
    fixture *f = context;
    f->order[f->order_count++] = 'Q';
    ++f->query_calls;
    *third_output = f->third_output;
    if (f->change_mode_on_query) *f->mode = f->mode_on_query;
    return f->query_status;
}

static int send(void *context, uint16_t tag, const uint8_t payload[4])
{
    fixture *f = context;
    f->order[f->order_count++] = 'S';
    ++f->send_calls;
    f->fifo_count_at_send = f->fifo->count;
    f->tag = tag;
    memcpy(f->payload, payload, sizeof f->payload);
    return f->send_status;
}

static void notify(void *context)
{
    fixture *f = context;
    f->order[f->order_count++] = 'N';
    ++f->notify_calls;
    *f->mode = 7; /* final 0xff write must come after this callback */
}

static m1_button_mailbox_ops ops_for(fixture *f)
{
    m1_button_mailbox_ops ops = {query, send, notify, f};
    return ops;
}

static void init(fixture *f, m1_button_fifo *fifo, uint8_t *mode)
{
    memset(f, 0, sizeof *f);
    m1_button_fifo_init(fifo);
    f->fifo = fifo;
    f->mode = mode;
}

static void assert_order(const fixture *f, const char *expected)
{
    assert(f->order_count == strlen(expected));
    assert(memcmp(f->order, expected, f->order_count) == 0);
}

static void test_mode_writers(void)
{
    uint8_t mode = 0;
    assert(m1_button_mailbox_update_mode(0, 0, 0) == M1_MAILBOX_BAD_ARGUMENT);
    assert(m1_button_mailbox_update_mode(&mode, 0x1f, 4) == 0 && mode == 0);
    assert(m1_button_mailbox_update_mode(&mode, 7, 4) == 0 && mode == 0);
    assert(m1_button_mailbox_update_mode(&mode, 15, 4) == 1 && mode == 1);
    assert(m1_button_mailbox_update_mode(&mode, 7, 4) == 1 && mode == 2);
    assert(m1_button_mailbox_update_mode(&mode, 0, 0xf4) == 1 && mode == 1);
    assert(m1_button_mailbox_update_mode(&mode, 0, 0) == 0 && mode == 1);
}

static void test_gates_and_empty(void)
{
    fixture f;
    m1_button_fifo fifo;
    m1_button_mailbox_ops ops;
    m1_button_mailbox_result result;
    uint8_t mode = 0;
    init(&f, &fifo, &mode);
    ops = ops_for(&f);
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_SKIPPED_MODE && mode == 0);
    assert_order(&f, "");
    mode = 1;
    f.third_output = 0x1234;
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_BLOCKED_PENDING && mode == 1);
    assert_order(&f, "Q");
    f.third_output = 0;
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_EMPTY && mode == 1);
    assert_order(&f, "QQ");
    mode = 2;
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_SENT && result.used_fallback &&
           !result.consumed_fifo && mode == 0xff);
    assert(result.query_status == 0 && result.send_status == 0);
    assert(f.tag == M1_BUTTON_MAILBOX_TAG && f.fifo_count_at_send == 0);
    assert(memcmp(f.payload, (uint8_t[]){1, 15, 0, 0}, 4) == 0);
    assert_order(&f, "QQQSN");
}

static void test_query_error_and_send_failure(void)
{
    fixture f;
    m1_button_fifo fifo;
    m1_button_mailbox_ops ops;
    m1_button_mailbox_result result;
    uint8_t mode = 1;
    init(&f, &fifo, &mode);
    assert(m1_button_fifo_push_word(&fifo, UINT32_C(0x02018006)) == 0);
    assert(m1_button_fifo_push_word(&fifo, UINT32_C(0x02018005)) == 0);
    f.query_status = -18;
    f.third_output = 0xdeadbeef;
    f.send_status = -34;
    ops = ops_for(&f);
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_SEND_FAILED &&
           result.query_status == -18 && result.send_status == -34);
    assert(result.consumed_fifo && !result.used_fallback && mode == 0xff);
    assert(f.fifo_count_at_send == 1 && fifo.count == 1);
    assert(f.tag == UINT16_C(0x0104));
    assert(memcmp(f.payload, (uint8_t[]){2, 1, 0x80, 6}, 4) == 0);
    assert(memcmp(fifo.bytes[0], (uint8_t[]){2, 1, 0x80, 5}, 4) == 0);
    assert_order(&f, "QSN");
}

static void test_reread_mode_and_validation(void)
{
    fixture f;
    m1_button_fifo fifo;
    m1_button_mailbox_ops ops;
    m1_button_mailbox_result result;
    uint8_t mode = 1;
    init(&f, &fifo, &mode);
    ops = ops_for(&f);
    f.change_mode_on_query = 1;
    f.mode_on_query = 0;
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_EMPTY && mode == 0);
    assert_order(&f, "Q");

    init(&f, &fifo, &mode);
    ops = ops_for(&f);
    mode = 1;
    f.change_mode_on_query = 1;
    f.mode_on_query = 0;
    assert(m1_button_fifo_push_word(&fifo, UINT32_C(0x0201805d)) == 0);
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_SENT && result.consumed_fifo &&
           mode == 0xff && f.fifo_count_at_send == 0);
    assert_order(&f, "QSN");

    init(&f, &fifo, &mode);
    ops = ops_for(&f);
    mode = 1;
    fifo.count = M1_BUTTON_FIFO_CAPACITY + 1;
    result = m1_button_mailbox_step(&fifo, &mode, &ops);
    assert(result.outcome == M1_MAILBOX_CORRUPT_FIFO && mode == 1);
    assert_order(&f, "");
    assert(m1_button_mailbox_step(0, &mode, &ops).outcome ==
           M1_MAILBOX_BAD_ARGUMENT);
    assert(m1_button_mailbox_step(&fifo, 0, &ops).outcome ==
           M1_MAILBOX_BAD_ARGUMENT);
    ops.notify = 0;
    assert(m1_button_mailbox_step(&fifo, &mode, &ops).outcome ==
           M1_MAILBOX_BAD_ARGUMENT);
}

int main(void)
{
    test_mode_writers();
    test_gates_and_empty();
    test_query_error_and_send_failure();
    test_reread_mode_and_validation();
    puts("{\"status\":\"passed\",\"scenarios\":4}");
    return 0;
}
