/* SPDX-License-Identifier: MIT */
#ifndef M1_READY_QUEUE_H
#define M1_READY_QUEUE_H

#include <stddef.h>
#include <stdint.h>

#define M1_READY_PRIORITY_COUNT 32u
#define M1_READY_BITMAP_BYTES 4u

typedef struct m1_ready_link {
    struct m1_ready_link *next;
    struct m1_ready_link *previous;
} m1_ready_link;

struct m1_ready_queue;
typedef struct m1_ready_node {
    m1_ready_link link;
    struct m1_ready_queue *owner;
    uint8_t priority;             /* 0 is highest, 31 lowest; not public 1..32 */
} m1_ready_node;

typedef struct m1_ready_queue {
    m1_ready_link heads[M1_READY_PRIORITY_COUNT];
    uint8_t bitmap[M1_READY_BITMAP_BYTES]; /* bit p = priority p nonempty */
    size_t count;
} m1_ready_queue;

typedef enum m1_ready_result {
    M1_READY_OK = 0,
    M1_READY_BAD_ARGUMENT = -1,
    M1_READY_ALREADY_QUEUED = -2,
    M1_READY_NOT_QUEUED = -3,
    M1_READY_WRONG_QUEUE = -4,
    M1_READY_EMPTY = -5,
    M1_READY_OVERFLOW = -6,
    M1_READY_CORRUPT = -7
} m1_ready_result;

/* Own portable structures, not binary-compatible vendor TCB/header structures.
 * Models ordinary FIFO ready insertion/removal only. Vendor flag bit 0 and
 * preferred-task flag bit 1/state+0x10c behavior are intentionally out of scope.
 * Caller serializes all operations (IRQ/lock implementation is not supplied).
 * Nodes must be initialized, live, and unmodified while queued. Initialize a
 * queue only when fresh/empty and a node only when fresh/detached.
 */
void m1_ready_queue_init(m1_ready_queue *queue);
m1_ready_result m1_ready_node_init(m1_ready_node *node, unsigned priority);
m1_ready_result m1_ready_push(m1_ready_queue *queue, m1_ready_node *node);
m1_ready_result m1_ready_remove(m1_ready_queue *queue, m1_ready_node *node);
m1_ready_node *m1_ready_peek(const m1_ready_queue *queue);
m1_ready_result m1_ready_pop(m1_ready_queue *queue, m1_ready_node **node);
uint32_t m1_ready_bitmap(const m1_ready_queue *queue);
unsigned m1_ready_highest_priority(const m1_ready_queue *queue); /* 32 if empty */
/* Structural invariant check, bounded by count. Requires valid live pointers;
 * it is not a memory-safety verifier for arbitrary corrupted pointer values. */
m1_ready_result m1_ready_validate(const m1_ready_queue *queue);

#endif
