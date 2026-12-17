/* SPDX-License-Identifier: MIT */
#include "m1_button_filters.h"

static m1_button_step_result step_result(int status, uint32_t event_word)
{
    m1_button_step_result result;
    result.status = status;
    result.event_word = event_word;
    return result;
}

static int usable_sample(int read_status, const m1_channel_sample *sample)
{
    if (read_status != M1_CHANNEL_OK) return M1_BUTTON_INVALID_SAMPLE;
    return sample ? M1_BUTTON_OK : M1_BUTTON_BAD_ARGUMENT;
}

m1_button_step_result m1_button_edge_step(m1_button_edge_filter *state,
                                           int read_status,
                                           const m1_channel_sample *sample)
{
    uint32_t word;
    unsigned old, count, desired;
    int status;
    if (!state) return step_result(M1_BUTTON_BAD_ARGUMENT, 0);
    status = usable_sample(read_status, sample);
    if (status != M1_BUTTON_OK) return step_result(status, 0);

    word = state->word;
    old = (word >> 9) & 1u;
    word = (word & ~UINT32_C(0x100)) | (old << 8);
    if (word & UINT32_C(0x400)) {
        state->word = word;
        return step_result(M1_BUTTON_OK, 0);
    }
    desired = (old ? state->threshold_if_set : state->threshold_if_clear)
              >= sample->level8;
    count = word & 0xffu;
    if (desired && count < 1u) ++count;
    else if (!desired && count > 0u) --count;
    word = (word & ~UINT32_C(0xff)) | count;
    if (count == 1u && !(word & UINT32_C(0x200))) word |= UINT32_C(0x200);
    else if (count == 0u && (word & UINT32_C(0x200)))
        word &= ~UINT32_C(0x200);
    state->word = word;
    return step_result(M1_BUTTON_OK,
                       (((word >> 9) & 1u) != old) ? state->event_word : 0);
}

m1_button_step_result m1_button_range_step(m1_button_range_filter *state,
                                            int read_status,
                                            const m1_channel_sample *sample)
{
    unsigned bucket = 0;
    int status;
    if (!state) return step_result(M1_BUTTON_BAD_ARGUMENT, 0);
    status = usable_sample(read_status, sample);
    if (status != M1_BUTTON_OK) return step_result(status, 0);

    while (bucket < 5u && state->thresholds[bucket] > sample->level8)
        ++bucket;
    if (bucket != state->candidate) {
        state->candidate = (uint8_t)bucket;
        state->counter = 0;
        return step_result(M1_BUTTON_OK, 0);
    }
    if (state->counter >= state->hold) return step_result(M1_BUTTON_OK, 0);
    ++state->counter;
    if (state->counter != state->hold || state->confirmed == state->candidate)
        return step_result(M1_BUTTON_OK, 0);
    state->confirmed = state->candidate;
    return step_result(M1_BUTTON_OK, state->event_word);
}

void m1_button_fifo_init(m1_button_fifo *fifo)
{
    unsigned i, j;
    if (!fifo) return;
    fifo->count = 0;
    for (i = 0; i < M1_BUTTON_FIFO_CAPACITY; ++i)
        for (j = 0; j < 4; ++j) fifo->bytes[i][j] = 0;
}

int m1_button_fifo_push_word(m1_button_fifo *fifo, uint32_t event_word)
{
    unsigned i;
    if (!fifo) return M1_BUTTON_BAD_ARGUMENT;
    if (fifo->count > M1_BUTTON_FIFO_CAPACITY) return M1_BUTTON_CORRUPT;
    if (fifo->count == M1_BUTTON_FIFO_CAPACITY) return M1_BUTTON_FIFO_FULL;
    for (i = 0; i < 4; ++i)
        fifo->bytes[fifo->count][i] = (uint8_t)(event_word >> (24u - 8u*i));
    ++fifo->count;
    return M1_BUTTON_OK;
}

m1_button_pop_result m1_button_fifo_pop(m1_button_fifo *fifo)
{
    m1_button_pop_result result = {M1_BUTTON_OK, {0, 0, 0, 0}};
    unsigned i, j;
    if (!fifo) {
        result.status = M1_BUTTON_BAD_ARGUMENT;
        return result;
    }
    if (fifo->count > M1_BUTTON_FIFO_CAPACITY) {
        result.status = M1_BUTTON_CORRUPT;
        return result;
    }
    if (fifo->count == 0) {
        result.status = M1_BUTTON_FIFO_EMPTY;
        return result;
    }
    for (j = 0; j < 4; ++j) result.bytes[j] = fifo->bytes[0][j];
    for (i = 1; i < fifo->count; ++i)
        for (j = 0; j < 4; ++j) fifo->bytes[i - 1][j] = fifo->bytes[i][j];
    --fifo->count;
    return result;
}
