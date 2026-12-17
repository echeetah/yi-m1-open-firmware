/* SPDX-License-Identifier: MIT */
/* Separate finite-state review and read -> filter -> FIFO host composition. */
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

static unsigned edge_cases, range_cases;

static void review_edge(void)
{
    unsigned count, old, inhibited, desired, saved_bit;
    for (count = 0; count < 256; ++count)
        for (old = 0; old < 2; ++old)
            for (inhibited = 0; inhibited < 2; ++inhibited)
                for (desired = 0; desired < 2; ++desired)
                    for (saved_bit = 0; saved_bit < 2; ++saved_bit) {
                        uint32_t initial = UINT32_C(0x80010000) | count |
                                           (old << 9) | (inhibited << 10) |
                                           (saved_bit << 8);
                        unsigned next_count = count, next_bit = old;
                        uint32_t expected;
                        m1_button_edge_filter filter = {
                            desired ? 100 : 99, desired ? 100 : 99,
                            initial, UINT32_C(0x02018006)
                        };
                        m1_channel_sample sample = level(100);
                        m1_button_step_result result =
                            m1_button_edge_step(&filter, M1_CHANNEL_OK, &sample);
                        if (!inhibited) {
                            if (desired) next_count = count == 0 ? 1 : count;
                            else next_count = count == 0 ? 0 : count - 1;
                            if (next_count == 0) next_bit = 0;
                            else if (next_count == 1) next_bit = 1;
                        }
                        expected = (initial & ~UINT32_C(0x3ff)) |
                                   (old << 8) | (next_bit << 9) | next_count;
                        assert(result.status == M1_BUTTON_OK);
                        assert(filter.word == expected);
                        assert(result.event_word ==
                               (next_bit != old ? UINT32_C(0x02018006) : 0));
                        ++edge_cases;
                    }
}

static void review_range(void)
{
    static const uint16_t vectors[][5] = {
        {100, 0, 0, 0, 0}, {256, 256, 256, 256, 256},
        {0, 0, 0, 0, 0}, {10, 20, 30, 40, 50},
        {50, 40, 30, 20, 10}
    };
    static const unsigned samples[] = {0, 1, 50, 100, 255};
    static const unsigned values[] = {0, 1, 5, 255};
    static const unsigned counters[] = {0, 1, 2, 254, 255};
    unsigned v, x, c, d, h, n;
    for (v = 0; v < sizeof(vectors) / sizeof(vectors[0]); ++v)
        for (x = 0; x < sizeof(samples) / sizeof(samples[0]); ++x)
            for (c = 0; c < sizeof(values) / sizeof(values[0]); ++c)
                for (d = 0; d < sizeof(values) / sizeof(values[0]); ++d)
                    for (h = 0; h < sizeof(values) / sizeof(values[0]); ++h)
                        for (n = 0; n < sizeof(counters) / sizeof(counters[0]); ++n) {
                            unsigned bucket, counter = counters[n];
                            unsigned candidate = values[c], confirmed = values[d];
                            unsigned hold = values[h];
                            uint32_t event = 0;
                            m1_button_range_filter filter = {{0}, 0, 0, 0, 0,
                                                              UINT32_C(0x0201805d)};
                            m1_channel_sample sample = level(samples[x]);
                            m1_button_step_result result;
                            memcpy(filter.thresholds, vectors[v], sizeof(filter.thresholds));
                            filter.counter = (uint8_t)counter;
                            filter.candidate = (uint8_t)candidate;
                            filter.confirmed = (uint8_t)confirmed;
                            filter.hold = (uint8_t)hold;
                            for (bucket = 0; bucket < 5; ++bucket)
                                if (vectors[v][bucket] <= samples[x]) break;
                            if (bucket != candidate) {
                                candidate = bucket;
                                counter = 0;
                            } else if (counter < hold) {
                                ++counter;
                                if (counter == hold && confirmed != candidate) {
                                    confirmed = candidate;
                                    event = UINT32_C(0x0201805d);
                                }
                            }
                            result = m1_button_range_step(&filter, M1_CHANNEL_OK, &sample);
                            assert(result.status == M1_BUTTON_OK &&
                                   result.event_word == event);
                            assert(filter.counter == counter &&
                                   filter.candidate == candidate &&
                                   filter.confirmed == confirmed && filter.hold == hold);
                            ++range_cases;
                        }
}

typedef struct fake_register {
    uint32_t address;
    uint32_t word;
    unsigned calls;
    int fail;
} fake_register;

static int fake_read(void *context, uint32_t address, uint32_t *word)
{
    fake_register *reg = context;
    assert(address == reg->address);
    ++reg->calls;
    *word = reg->word;
    return reg->fail;
}

static void enqueue_event(m1_button_fifo *fifo, m1_button_step_result result)
{
    assert(result.status == M1_BUTTON_OK);
    if (result.event_word)
        assert(m1_button_fifo_push_word(fifo, result.event_word) == M1_BUTTON_OK);
}

static void run_channel(m1_button_fifo *fifo, unsigned channel,
                        const unsigned *levels, unsigned length,
                        m1_button_edge_filter *edge,
                        m1_button_range_filter *range)
{
    fake_register reg = {0};
    m1_channel_sample sample;
    unsigned i;
    assert((edge != 0) != (range != 0));
    reg.address = UINT32_C(0x301502c0) + 4u * (channel / 2u);
    for (i = 0; i < length; ++i) {
        unsigned before;
        uint32_t edge_word_before = edge ? edge->word : 0;
        unsigned counter_before = range ? range->counter : 0;
        unsigned candidate_before = range ? range->candidate : 0;
        unsigned confirmed_before = range ? range->confirmed : 0;
        uint32_t raw = levels[i] << 4;
        int status;
        reg.word = channel & 1u ? raw << 16 : raw;
        status = m1_channel_read(10, channel, fake_read, &reg, &sample);
        assert(status == M1_CHANNEL_OK && sample.level8 == levels[i]);
        enqueue_event(fifo, edge ? m1_button_edge_step(edge, status, &sample) :
                             m1_button_range_step(range, status, &sample));
        if (i != 0) continue;
        edge_word_before = edge ? edge->word : 0;
        counter_before = range ? range->counter : 0;
        candidate_before = range ? range->candidate : 0;
        confirmed_before = range ? range->confirmed : 0;
        before = fifo->count;
        reg.fail = -1;
        status = m1_channel_read(10, channel, fake_read, &reg, &sample);
        assert(status == M1_CHANNEL_READ_FAILED && sample.level8 == 0);
        assert((edge ? m1_button_edge_step(edge, status, &sample) :
                       m1_button_range_step(range, status, &sample)).status ==
               M1_BUTTON_INVALID_SAMPLE);
        assert(fifo->count == before);
        if (edge) assert(edge->word == edge_word_before);
        if (range) assert(range->counter == counter_before &&
                          range->candidate == candidate_before &&
                          range->confirmed == confirmed_before);
        before = reg.calls;
        status = m1_channel_read(0, channel, fake_read, &reg, &sample);
        assert(status == M1_CHANNEL_DISABLED && reg.calls == before);
        assert((edge ? m1_button_edge_step(edge, status, &sample) :
                       m1_button_range_step(range, status, &sample)).status ==
               M1_BUTTON_INVALID_SAMPLE);
        if (edge) assert(edge->word == edge_word_before);
        if (range) assert(range->counter == counter_before &&
                          range->candidate == candidate_before &&
                          range->confirmed == confirmed_before);
        reg.fail = 0;
    }
    assert(reg.calls == length + 1);
}

static void review_composed_path(void)
{
    static const unsigned edge_levels[] = {50, 50, 150, 150};
    static const unsigned range_levels[] = {50, 50, 50, 150, 150};
    static const unsigned keys[] = {6, 6, 5, 5, 0x5d, 0x5d, 0x5e, 0x5e};
    m1_button_edge_filter edge9 = {100, 100, 0, UINT32_C(0x02018006)};
    m1_button_edge_filter edge3 = {100, 100, 0, UINT32_C(0x02018005)};
    m1_button_range_filter range5 = {{100, 0, 0, 0, 0}, 0, 0, 0, 1,
                                     UINT32_C(0x0201805d)};
    m1_button_range_filter range6 = {{100, 0, 0, 0, 0}, 0, 0, 0, 1,
                                     UINT32_C(0x0201805e)};
    m1_button_fifo fifo;
    unsigned i;
    m1_button_fifo_init(&fifo);
    run_channel(&fifo, 9, edge_levels, 4, &edge9, 0);
    run_channel(&fifo, 3, edge_levels, 4, &edge3, 0);
    run_channel(&fifo, 5, range_levels, 5, 0, &range5);
    run_channel(&fifo, 6, range_levels, 5, 0, &range6);
    assert(fifo.count == sizeof(keys) / sizeof(keys[0]));
    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        m1_button_pop_result popped = m1_button_fifo_pop(&fifo);
        assert(popped.status == M1_BUTTON_OK && popped.bytes[0] == 2 &&
               popped.bytes[1] == 1 && popped.bytes[2] == 0x80 &&
               popped.bytes[3] == keys[i]);
    }
    assert(fifo.count == 0);
}

static void review_fifo_sequence(void)
{
    m1_button_fifo fifo;
    uint32_t expected[M1_BUTTON_FIFO_CAPACITY];
    uint32_t seed = UINT32_C(0x6b258e93);
    unsigned count = 0, step, i;
    m1_button_fifo_init(&fifo);
    for (step = 0; step < 10000; ++step) {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        if (seed & 1u) {
            uint32_t word = UINT32_C(0x02018000) | ((seed >> 8) & 0xffu);
            int status = m1_button_fifo_push_word(&fifo, word);
            if (count == M1_BUTTON_FIFO_CAPACITY)
                assert(status == M1_BUTTON_FIFO_FULL);
            else {
                assert(status == M1_BUTTON_OK);
                expected[count++] = word;
            }
        } else {
            m1_button_pop_result popped = m1_button_fifo_pop(&fifo);
            if (count == 0) assert(popped.status == M1_BUTTON_FIFO_EMPTY);
            else {
                uint32_t word = expected[0];
                assert(popped.status == M1_BUTTON_OK);
                assert(popped.bytes[0] == (uint8_t)(word >> 24) &&
                       popped.bytes[1] == (uint8_t)(word >> 16) &&
                       popped.bytes[2] == (uint8_t)(word >> 8) &&
                       popped.bytes[3] == (uint8_t)word);
                for (i = 1; i < count; ++i) expected[i - 1] = expected[i];
                --count;
            }
        }
        assert(fifo.count == count);
    }
}

int main(void)
{
    review_edge();
    review_range();
    review_composed_path();
    review_fifo_sequence();
    printf("{\"status\":\"passed\",\"edge_states\":%u,"
           "\"range_states\":%u,\"composed_keys\":8,"
           "\"fifo_operations\":10000}\n", edge_cases, range_cases);
    return 0;
}
