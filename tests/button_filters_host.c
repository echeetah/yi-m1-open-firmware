/* SPDX-License-Identifier: MIT */
#include "m1_button_filters.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static m1_channel_sample level(unsigned value)
{
    m1_channel_sample sample = {0};
    sample.level8 = (uint8_t)value;
    return sample;
}

static void test_edge(void)
{
    const unsigned samples[] = {50, 50, 150, 150};
    const uint32_t words[] = {0x201u, 0x301u, 0x100u, 0};
    const uint32_t events[] = {0x02018006u, 0, 0x02018006u, 0};
    m1_button_edge_filter state = {100, 100, 0, 0x02018006u};
    m1_button_edge_filter saved;
    m1_button_step_result result;
    m1_channel_sample sample;
    unsigned i;
    for (i = 0; i < 4; ++i) {
        sample = level(samples[i]);
        result = m1_button_edge_step(&state, M1_CHANNEL_OK, &sample);
        assert(result.status == M1_BUTTON_OK && result.event_word == events[i]);
        assert(state.word == words[i]);
    }
    saved = state;
    result = m1_button_edge_step(&state, M1_CHANNEL_READ_FAILED, &sample);
    assert(result.status == M1_BUTTON_INVALID_SAMPLE && result.event_word == 0);
    assert(memcmp(&state, &saved, sizeof(state)) == 0);
    result = m1_button_edge_step(&state, M1_CHANNEL_OK, 0);
    assert(result.status == M1_BUTTON_BAD_ARGUMENT && state.word == saved.word);
    result = m1_button_edge_step(0, M1_CHANNEL_OK, &sample);
    assert(result.status == M1_BUTTON_BAD_ARGUMENT);

    state.word = 0x600u; /* old bit9=1, inhibition bit10=1 */
    sample = level(150);
    result = m1_button_edge_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.status == 0 && result.event_word == 0 && state.word == 0x700u);
    state.word = 2u; /* anomalous counter: descending to one sets bit9 */
    result = m1_button_edge_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0x02018006u && state.word == 0x201u);
    state.word = 0xffu;
    sample = level(50);
    result = m1_button_edge_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0 && state.word == 0xffu);
    state.word = 0;
    sample = level(100); /* equality is desired=1 */
    result = m1_button_edge_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0x02018006u && state.word == 0x201u);
}

static void test_range(void)
{
    const unsigned samples[] = {50, 50, 50, 150, 150};
    const unsigned candidates[] = {1, 1, 1, 0, 0};
    const unsigned counters[] = {0, 1, 1, 0, 1};
    const uint32_t events[] = {0, 0x0201805du, 0, 0, 0x0201805du};
    m1_button_range_filter state = {{100, 0, 0, 0, 0}, 0, 0, 0, 1,
                                    0x0201805du};
    m1_button_range_filter saved;
    m1_button_step_result result;
    m1_channel_sample sample;
    unsigned i;
    for (i = 0; i < 5; ++i) {
        sample = level(samples[i]);
        result = m1_button_range_step(&state, M1_CHANNEL_OK, &sample);
        assert(result.status == 0 && result.event_word == events[i]);
        assert(state.candidate == candidates[i] && state.counter == counters[i]);
    }
    assert(state.confirmed == 0);
    saved = state;
    result = m1_button_range_step(&state, M1_CHANNEL_READ_FAILED, &sample);
    assert(result.status == M1_BUTTON_INVALID_SAMPLE && result.event_word == 0);
    assert(memcmp(&state, &saved, sizeof(state)) == 0);
    result = m1_button_range_step(&state, M1_CHANNEL_OK, 0);
    assert(result.status == M1_BUTTON_BAD_ARGUMENT);
    result = m1_button_range_step(0, M1_CHANNEL_OK, &sample);
    assert(result.status == M1_BUTTON_BAD_ARGUMENT);

    for (i = 0; i < 5; ++i) state.thresholds[i] = 256;
    state.counter = 254; state.candidate = 5; state.confirmed = 0;
    state.hold = 255; state.event_word = 0x0201805eu;
    sample = level(255); /* all five thresholds higher: bucket 5 */
    result = m1_button_range_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0x0201805eu && state.counter == 255 &&
           state.confirmed == 5);
    result = m1_button_range_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0 && state.counter == 255);
    state.hold = 0; state.counter = 0; state.confirmed = 0;
    result = m1_button_range_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0 && state.counter == 0 && state.confirmed == 0);
    state.hold = 1; state.counter = 0; state.event_word = 0;
    result = m1_button_range_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0 && state.counter == 1 && state.confirmed == 5);
    state.candidate = 255; state.counter = 99;
    result = m1_button_range_step(&state, M1_CHANNEL_OK, &sample);
    assert(result.event_word == 0 && state.candidate == 5 && state.counter == 0);
}

static void test_fifo(void)
{
    m1_button_fifo fifo;
    m1_button_pop_result popped;
    unsigned i;
    assert(m1_button_fifo_push_word(0, 0) == M1_BUTTON_BAD_ARGUMENT);
    assert(m1_button_fifo_pop(0).status == M1_BUTTON_BAD_ARGUMENT);
    m1_button_fifo_init(&fifo);
    assert(fifo.count == 0);
    popped = m1_button_fifo_pop(&fifo);
    assert(popped.status == M1_BUTTON_FIFO_EMPTY &&
           popped.bytes[0] == 0 && popped.bytes[3] == 0);
    for (i = 0; i < M1_BUTTON_FIFO_CAPACITY; ++i)
        assert(m1_button_fifo_push_word(&fifo, UINT32_C(0x02018000) | i) == 0);
    assert(fifo.count == M1_BUTTON_FIFO_CAPACITY);
    assert(m1_button_fifo_push_word(&fifo, 0x020180ffu) == M1_BUTTON_FIFO_FULL);
    assert(fifo.count == M1_BUTTON_FIFO_CAPACITY);
    popped = m1_button_fifo_pop(&fifo);
    assert(popped.status == 0 && popped.bytes[3] == 0 &&
           fifo.count == M1_BUTTON_FIFO_CAPACITY - 1);
    assert(m1_button_fifo_push_word(&fifo, 0x020180feu) == 0);
    for (i = 1; i < M1_BUTTON_FIFO_CAPACITY; ++i) {
        popped = m1_button_fifo_pop(&fifo);
        assert(popped.status == 0 && popped.bytes[0] == 2 &&
               popped.bytes[1] == 1 && popped.bytes[2] == 0x80 &&
               popped.bytes[3] == i);
    }
    popped = m1_button_fifo_pop(&fifo);
    assert(popped.status == 0 && popped.bytes[0] == 2 &&
           popped.bytes[1] == 1 && popped.bytes[2] == 0x80 &&
           popped.bytes[3] == 0xfe);
    assert(fifo.count == 0 && m1_button_fifo_pop(&fifo).status == M1_BUTTON_FIFO_EMPTY);
    assert(m1_button_fifo_push_word(&fifo, 0x02018006u) == 0);
    popped = m1_button_fifo_pop(&fifo);
    assert(popped.status == 0 && popped.bytes[0] == 2 &&
           popped.bytes[1] == 1 && popped.bytes[2] == 0x80 && popped.bytes[3] == 6);
    fifo.count = M1_BUTTON_FIFO_CAPACITY + 1;
    assert(m1_button_fifo_push_word(&fifo, 0) == M1_BUTTON_CORRUPT);
    assert(m1_button_fifo_pop(&fifo).status == M1_BUTTON_CORRUPT);
    assert(fifo.count == M1_BUTTON_FIFO_CAPACITY + 1);
}

int main(void)
{
    test_edge();
    test_range();
    test_fifo();
    puts("{\"status\":\"passed\",\"edge_cases\":8,\"range_cases\":10,\"fifo_capacity\":64}");
    return 0;
}
