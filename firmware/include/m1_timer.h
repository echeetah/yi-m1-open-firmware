/* SPDX-License-Identifier: MIT */
#ifndef M1_TIMER_H
#define M1_TIMER_H
#include <stddef.h>
#include <stdint.h>
#define M1_TIMER_LIMIT 1024u
enum { M1_TIMER_OK=0, M1_TIMER_BAD_PARAMETER=-17, M1_TIMER_NO_SLOT=-34,
       M1_TIMER_BAD_STATE=-41, M1_TIMER_CORRUPT=-50 };
typedef void (*m1_timer_callback)(void *argument);
typedef struct m1_timer_queue m1_timer_queue;
typedef struct m1_timer_event {
    struct m1_timer_event *next, *previous;
    m1_timer_queue *owner;
    uint64_t deadline;
    m1_timer_callback callback;
    void *argument;
} m1_timer_event;
struct m1_timer_queue {
    uint64_t now;
    m1_timer_event sentinel;
    size_t count;
    unsigned processing;
};
/* Own ABI. All objects stationary/live; caller serializes every operation,
 * including callbacks. Initialize only fresh/empty queues/events. No allocator,
 * peripheral clock or scheduler is provided. Metadata must not be edited.
 */
void m1_timer_init(m1_timer_queue *queue,uint64_t initial_now);
void m1_timer_event_init(m1_timer_event *event);
int m1_timer_validate(const m1_timer_queue *queue);
/* Factory lower-level after relation: now+delay+1 modulo2^64; -1 detached.
 * Own policy rejects delay<-1, duplicate insertion and >1024 queued events.
 * NULL callbacks are supported (expiry simply removes the event).
 */
int m1_timer_after(m1_timer_queue*,m1_timer_event*,int32_t delay,
                   m1_timer_callback,void*);
/* Absolute deadline must be now or at most INT64_MAX ticks in the future.
 * During a callback, deadline==now is rejected to prevent same-tick rearm loops.
 * Other past deadlines and the ambiguous half-range are rejected.
 */
int m1_timer_at(m1_timer_queue*,m1_timer_event*,uint64_t deadline,
                m1_timer_callback,void*);
int m1_timer_cancel(m1_timer_event*); /* inactive initialized event: OK */
/* Advances exactly one software tick. FIFO at equal deadlines; unlink before
 * callback permits cancellation of neighbors/rearming self with after(0).
 * Recursive tick is rejected. Callback budget1024 bounds hostile rearming.
 */
int m1_timer_tick(m1_timer_queue*);
#endif
