/* SPDX-License-Identifier: MIT */
#include "m1_context.h"
#include "m1_ready_queue.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
static void context_case(uint32_t entry, uint32_t arg, uint32_t exinf)
{
    m1_arm_task_frame frame;
    unsigned char before[M1_CONTEXT_BYTES];
    unsigned char *bytes = (unsigned char *)&frame;
    uint32_t expected[M1_CONTEXT_WORDS];
    unsigned i;
    for (i = 0; i < M1_CONTEXT_BYTES; ++i) bytes[i] = (unsigned char)(i * 37u + 11u);
    memcpy(before, bytes, sizeof before);
    memcpy(expected, before, sizeof expected);
    expected[0] = arg; expected[1] = exinf; expected[12] = 0;
    expected[16] = (entry & 1u) != 0 ? 0x33u : 0x13u;
    expected[18] = entry & ~UINT32_C(1);
    CHECK(m1_context_seed(&frame, entry, arg, exinf) == M1_CONTEXT_OK);
    CHECK(memcmp(bytes, expected, sizeof expected) == 0);
    for (i = 0; i < M1_CONTEXT_WORDS; ++i)
        if ((M1_CONTEXT_SEEDED_WORD_MASK & (1u << i)) == 0)
            CHECK(memcmp(bytes + i * 4, before + i * 4, 4) == 0);
    printf("{\"entry\":%u,\"arg\":%u,\"exinf\":%u,\"bytes\":\"", entry, arg, exinf);
    for (i = 0; i < sizeof frame; ++i) printf("%02x", bytes[i]);
    printf("\"}");
}
static uint32_t rng = UINT32_C(0x7123baba);
static uint32_t random_word(void)
{
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng;
}
static void queue_tests(void)
{
    m1_ready_queue q, other;
    m1_ready_node nodes[64], *out;
    unsigned i, step;
    unsigned active[64] = {0};
    unsigned long stamps[64] = {0}, serial = 0;
    m1_ready_queue_init(&q); m1_ready_queue_init(&other);
    CHECK(m1_ready_validate(&q) == M1_READY_OK);
    CHECK(m1_ready_pop(&q, &out) == M1_READY_EMPTY && out == NULL);
    CHECK(m1_ready_highest_priority(&q) == 32);
    for (i = 0; i < 64; ++i) CHECK(m1_ready_node_init(&nodes[i], i % 32) == M1_READY_OK);
    CHECK(m1_ready_node_init(NULL, 0) == M1_READY_BAD_ARGUMENT);
    CHECK(m1_ready_node_init(&nodes[0], 32) == M1_READY_BAD_ARGUMENT);
    CHECK(nodes[0].priority == 0 && nodes[0].owner == NULL);
    CHECK(m1_ready_push(NULL, &nodes[0]) == M1_READY_BAD_ARGUMENT);
    CHECK(m1_ready_remove(&q, &nodes[0]) == M1_READY_NOT_QUEUED);
    for (i = 0; i < 32; ++i) {
        CHECK(m1_ready_push(&q, &nodes[i]) == M1_READY_OK);
        CHECK(m1_ready_bitmap(&q) == (UINT32_MAX >> (31u - i)));
        CHECK(q.bitmap[i / 8] == (uint8_t)(UINT32_C(0xff) >> (7u - i % 8u)));
        CHECK(m1_ready_highest_priority(&q) == 0);
    }
    CHECK(m1_ready_push(&q, &nodes[0]) == M1_READY_ALREADY_QUEUED);
    CHECK(m1_ready_push(&other, &nodes[0]) == M1_READY_ALREADY_QUEUED);
    CHECK(m1_ready_remove(&other, &nodes[0]) == M1_READY_WRONG_QUEUE);
    CHECK(q.count == 32 && other.count == 0);
    for (i = 0; i < 32; ++i) {
        CHECK(m1_ready_pop(&q, &out) == M1_READY_OK && out == &nodes[i]);
        CHECK(m1_ready_validate(&q) == M1_READY_OK);
    }
    CHECK(m1_ready_bitmap(&q) == 0);
    /* Same-priority tail insertion; remove middle, head, then final tail. */
    for (i = 0; i < 4; ++i) {
        CHECK(m1_ready_node_init(&nodes[i], 9) == M1_READY_OK);
        CHECK(m1_ready_push(&q, &nodes[i]) == M1_READY_OK);
    }
    CHECK(m1_ready_remove(&q, &nodes[1]) == M1_READY_OK);
    CHECK(m1_ready_remove(&q, &nodes[1]) == M1_READY_NOT_QUEUED);
    CHECK(m1_ready_pop(&q, &out) == M1_READY_OK && out == &nodes[0]);
    CHECK(m1_ready_bitmap(&q) == (1u << 9));
    CHECK(m1_ready_remove(&q, &nodes[3]) == M1_READY_OK);
    CHECK(m1_ready_pop(&q, &out) == M1_READY_OK && out == &nodes[2]);
    CHECK(m1_ready_bitmap(&q) == 0);
    q.count = SIZE_MAX;
    CHECK(m1_ready_push(&q, &nodes[0]) == M1_READY_OVERFLOW);
    q.count = 0;
    CHECK(m1_ready_validate(&q) == M1_READY_OK);
    CHECK(m1_ready_push(&q, &nodes[0]) == M1_READY_OK);
    q.bitmap[1] ^= 1;
    CHECK(m1_ready_validate(&q) == M1_READY_CORRUPT);
    q.bitmap[1] ^= 1;
    ++q.count; CHECK(m1_ready_validate(&q) == M1_READY_CORRUPT); --q.count;
    nodes[0].owner = &other; CHECK(m1_ready_validate(&q) == M1_READY_CORRUPT); nodes[0].owner = &q;
    CHECK(m1_ready_remove(&q, &nodes[0]) == M1_READY_OK);
    for (i = 0; i < 64; ++i) CHECK(m1_ready_node_init(&nodes[i], i % 32) == M1_READY_OK);
    /* Independent array oracle: order comes from timestamps, not link traversal. */
    for (step = 0; step < 20000; ++step) {
        unsigned index = random_word() % 64u, op = random_word() % 3u;
        unsigned best = 64, count = 0;
        uint32_t bitmap = 0;
        for (i = 0; i < 64; ++i) if (active[i] && (best == 64 || nodes[i].priority < nodes[best].priority ||
            (nodes[i].priority == nodes[best].priority && stamps[i] < stamps[best]))) best = i;
        if (op == 0) {
            CHECK(m1_ready_push(&q, &nodes[index]) == (active[index] ? M1_READY_ALREADY_QUEUED : M1_READY_OK));
            if (!active[index]) { active[index] = 1; stamps[index] = ++serial; }
        } else if (op == 1) {
            CHECK(m1_ready_remove(&q, &nodes[index]) == (active[index] ? M1_READY_OK : M1_READY_NOT_QUEUED));
            active[index] = 0;
        } else {
            CHECK(m1_ready_pop(&q, &out) == (best == 64 ? M1_READY_EMPTY : M1_READY_OK));
            CHECK(out == (best == 64 ? NULL : &nodes[best]));
            if (best != 64) active[best] = 0;
        }
        best = 64;
        for (i = 0; i < 64; ++i) if (active[i]) {
            ++count; bitmap |= UINT32_C(1) << nodes[i].priority;
            if (best == 64 || nodes[i].priority < nodes[best].priority ||
                (nodes[i].priority == nodes[best].priority && stamps[i] < stamps[best])) best = i;
        }
        CHECK(q.count == count); CHECK(m1_ready_bitmap(&q) == bitmap);
        CHECK(m1_ready_peek(&q) == (best == 64 ? NULL : &nodes[best]));
        CHECK(m1_ready_highest_priority(&q) == (best == 64 ? 32 : nodes[best].priority));
        CHECK(m1_ready_validate(&q) == M1_READY_OK);
    }
}
int main(void)
{
    CHECK(m1_context_seed(NULL, 0, 0, 0) == M1_CONTEXT_BAD_ARGUMENT);
    printf("{\"frames\":[");
    context_case(0x52f0, 0x12345678, 0xabcdef01); printf(",");
    context_case(0x52f1, 0xfedcba98, 0x10203040); printf(",");
    context_case(0x52f2, 0, 0); printf("]");
    queue_tests();
    printf(",\"checks\":%u,\"random_steps\":20000,\"known_word_mask\":%u}\n", checks, M1_CONTEXT_SEEDED_WORD_MASK);
    return 0;
}
