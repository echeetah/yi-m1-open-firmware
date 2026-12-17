/* SPDX-License-Identifier: MIT */
#ifndef M1_BUTTON_FILTERS_H
#define M1_BUTTON_FILTERS_H
#include <stdint.h>
#include "m1_channel_input.h"

#define M1_BUTTON_FIFO_CAPACITY 64u

enum m1_button_status {
    M1_BUTTON_OK = 0,
    M1_BUTTON_BAD_ARGUMENT = -17,
    M1_BUTTON_INVALID_SAMPLE = -18,
    M1_BUTTON_FIFO_FULL = -34,
    M1_BUTTON_FIFO_EMPTY = -35,
    M1_BUTTON_CORRUPT = -50
};

typedef struct m1_button_step_result {
    int status;
    uint32_t event_word; /* zero means no enqueue attempt */
} m1_button_step_result;

/* Explicit state: the firmware image does not establish live thresholds or
 * every initial RAM byte. Bits 8/9/10 and the low count byte in word follow
 * the shown 0x2fa944 -> 0x2fa8d0 path; other bits are preserved.
 */
typedef struct m1_button_edge_filter {
    uint16_t threshold_if_clear;
    uint16_t threshold_if_set;
    uint32_t word;
    uint32_t event_word;
} m1_button_edge_filter;

typedef struct m1_button_range_filter {
    uint16_t thresholds[5];
    uint8_t counter;
    uint8_t candidate;
    uint8_t confirmed;
    uint8_t hold;
    uint32_t event_word;
} m1_button_range_filter;

/* A failed channel read cannot alter filter state or yield an event. This is
 * our safety policy; it intentionally differs from the vendor's -1 narrowing.
 * Callers must separately establish freshness and any caller-side enable gate.
 */
m1_button_step_result m1_button_edge_step(m1_button_edge_filter *state,
                                           int read_status,
                                           const m1_channel_sample *sample);
m1_button_step_result m1_button_range_step(m1_button_range_filter *state,
                                            int read_status,
                                            const m1_channel_sample *sample);

/* Own FIFO storage, not the firmware RAM ABI or mailbox transport. Live
 * entries are bytes[0..count-1]; each event word is serialized high byte
 * first, matching the shown r0,r1,r2,r3 callsite. Count>64 is rejected.
 */
typedef struct m1_button_fifo {
    uint8_t bytes[M1_BUTTON_FIFO_CAPACITY][4];
    unsigned count;
} m1_button_fifo;

typedef struct m1_button_pop_result {
    int status;
    uint8_t bytes[4];
} m1_button_pop_result;

void m1_button_fifo_init(m1_button_fifo *fifo);
int m1_button_fifo_push_word(m1_button_fifo *fifo, uint32_t event_word);
m1_button_pop_result m1_button_fifo_pop(m1_button_fifo *fifo);
#endif
