/* SPDX-License-Identifier: MIT */
#ifndef M1_HEAP_H
#define M1_HEAP_H
#include <stddef.h>
#include <stdint.h>

#define M1_HEAP_ALIGNMENT 8u

enum {
    M1_HEAP_OK = 0,
    M1_HEAP_BAD_ARGUMENT = -1,
    M1_HEAP_CORRUPT = -2,
    M1_HEAP_INVALID_POINTER = -3,
    M1_HEAP_DOUBLE_FREE = -4
};

/* Private bookkeeping representation. Keep this object stationary and outside
 * its arena. Initialize through m1_heap_init; do not edit or copy these fields.
 * Caller serializes ALL heap operations, including validation/stats.
 */
typedef struct m1_heap {
    uintptr_t arena_address;
    size_t arena_bytes;
    uintptr_t signature;
} m1_heap;

typedef struct m1_heap_stats {
    size_t arena_bytes;          /* usable aligned arena, including metadata */
    size_t capacity_bytes;       /* maximum payload with one free block */
    size_t total_free_bytes;     /* sum of currently free payload capacities */
    size_t largest_free_bytes;
    size_t allocated_blocks;
    size_t free_blocks;
    size_t allocated_bytes;      /* sum of requested live payload sizes */
} m1_heap_stats;

/* Trims up to 7 leading/trailing bytes to align the arena. Failure leaves the
 * heap object and arena unchanged. Successful reinitialization invalidates all
 * prior ownership: caller must ensure there are no live allocations first.
 */
int m1_heap_init(m1_heap *heap, void *arena, size_t bytes);

/* size==0, arithmetic overflow, corruption and exhaustion return NULL without
 * mutation. Returned payload is 8-byte aligned; its contents are unspecified.
 */
void *m1_heap_alloc(m1_heap *heap, size_t size);

/* Only a current allocation's exact returned pointer may be freed. NULL is a
 * no-op on a valid heap. Repeated frees fail; after coalescing an old boundary
 * may be INVALID_POINTER rather than DOUBLE_FREE. Address reuse cannot detect
 * stale aliases: caller must enforce lifecycle/generation ownership (ABA).
 */
int m1_heap_free(m1_heap *heap, void *pointer);
int m1_heap_validate(const m1_heap *heap);
/* Exact live payload pointer only. Returns requested bytes, or0 for an invalid
 * pointer/corrupt heap. Does not mutate or dereference the supplied pointer. */
size_t m1_heap_allocation_size(const m1_heap *heap, const void *pointer);
/* Output storage must be outside heap state and arena; unchanged on failure. */
int m1_heap_get_stats(const m1_heap *heap, m1_heap_stats *stats);
#endif
