/* SPDX-License-Identifier: MIT
 * Own first-fit arena allocator; deliberately not the vendor heap ABI.
 * Metadata uses byte encoding, avoiding alignment/effective-type assumptions
 * about caller-owned raw storage. No libc, IRQ control or external runtime.
 */
#include "m1_heap.h"

_Static_assert(sizeof(size_t) == sizeof(uintptr_t), "matching size/pointer width");
_Static_assert(sizeof(size_t) == 4 || sizeof(size_t) == 8, "32/64-bit port");
#define WORD_BYTES (sizeof(size_t))
#define HEADER_BYTES (4u * WORD_BYTES)
#define MIN_BLOCK_BYTES (HEADER_BYTES + M1_HEAP_ALIGNMENT)
#define ALLOCATED ((size_t)1)
#define FLAG_MASK ((size_t)7)
#define STATE_MAGIC ((uintptr_t)UINT32_C(0x4d314850))
#define BLOCK_MAGIC ((size_t)UINT32_C(0x6d31424b))

typedef struct block_info {
    size_t span_flags;
    size_t previous_span;
    size_t requested;
    size_t seal;
} block_info;

static uintptr_t state_signature(const m1_heap *heap)
{
    return STATE_MAGIC ^ (uintptr_t)heap ^ heap->arena_address
           ^ (uintptr_t)heap->arena_bytes;
}

static size_t read_word(const unsigned char *p)
{
    size_t value = 0;
    size_t byte;
    for (byte = 0; byte < WORD_BYTES; ++byte) {
        value |= (size_t)p[byte] << (byte * 8u);
    }
    return value;
}

static void write_word(unsigned char *p, size_t value)
{
    size_t byte;
    for (byte = 0; byte < WORD_BYTES; ++byte) {
        p[byte] = (unsigned char)(value >> (byte * 8u));
    }
}

static block_info read_block(const m1_heap *heap, size_t offset)
{
    const unsigned char *p = (const unsigned char *)heap->arena_address + offset;
    block_info block;
    block.span_flags = read_word(p);
    block.previous_span = read_word(p + WORD_BYTES);
    block.requested = read_word(p + 2u * WORD_BYTES);
    block.seal = read_word(p + 3u * WORD_BYTES);
    return block;
}

static size_t block_seal(const m1_heap *heap, size_t offset,
                         const block_info *block)
{
    return BLOCK_MAGIC ^ offset ^ block->span_flags ^ block->previous_span
           ^ block->requested ^ heap->arena_bytes;
}

static void write_block(const m1_heap *heap, size_t offset, block_info block)
{
    unsigned char *p = (unsigned char *)heap->arena_address + offset;
    block.seal = block_seal(heap, offset, &block);
    write_word(p, block.span_flags);
    write_word(p + WORD_BYTES, block.previous_span);
    write_word(p + 2u * WORD_BYTES, block.requested);
    write_word(p + 3u * WORD_BYTES, block.seal);
}

static int ranges_overlap(uintptr_t a, size_t an, uintptr_t b, size_t bn)
{
    /* Callers first establish that both ends are representable. */
    return a < b + bn && b < a + an;
}

static int state_valid(const m1_heap *heap)
{
    uintptr_t state;
    if (heap == NULL) {
        return M1_HEAP_BAD_ARGUMENT;
    }
    state = (uintptr_t)heap;
    if (state > UINTPTR_MAX - sizeof(*heap)
        || heap->arena_address == 0
        || (heap->arena_address & FLAG_MASK) != 0
        || (heap->arena_bytes & FLAG_MASK) != 0
        || heap->arena_bytes < MIN_BLOCK_BYTES
        || heap->arena_bytes > UINTPTR_MAX - heap->arena_address
        || heap->signature != state_signature(heap)
        || ranges_overlap(state, sizeof(*heap), heap->arena_address,
                          heap->arena_bytes)) {
        return M1_HEAP_CORRUPT;
    }
    return M1_HEAP_OK;
}

int m1_heap_validate(const m1_heap *heap)
{
    size_t offset = 0;
    size_t previous = 0;
    int previous_free = 0;
    int status = state_valid(heap);
    if (status != M1_HEAP_OK) {
        return status;
    }
    while (offset < heap->arena_bytes) {
        block_info block;
        size_t span;
        int is_free;
        if (heap->arena_bytes - offset < HEADER_BYTES) {
            return M1_HEAP_CORRUPT;
        }
        block = read_block(heap, offset);
        span = block.span_flags & ~FLAG_MASK;
        is_free = (block.span_flags & ALLOCATED) == 0;
        if ((block.span_flags & (FLAG_MASK & ~ALLOCATED)) != 0
            || span < MIN_BLOCK_BYTES
            || span > heap->arena_bytes - offset
            || block.previous_span != previous
            || block.seal != block_seal(heap, offset, &block)
            || (is_free && (block.requested != 0 || previous_free))
            || (!is_free && (block.requested == 0
                            || block.requested > span - HEADER_BYTES))) {
            return M1_HEAP_CORRUPT;
        }
        previous = span;
        previous_free = is_free;
        offset += span;
    }
    return M1_HEAP_OK;
}

int m1_heap_init(m1_heap *heap, void *arena, size_t bytes)
{
    uintptr_t begin = (uintptr_t)arena;
    uintptr_t aligned;
    uintptr_t state = (uintptr_t)heap;
    size_t leading;
    size_t usable;
    block_info initial;
    if (heap == NULL || arena == NULL || bytes > UINTPTR_MAX - begin
        || begin > UINTPTR_MAX - (M1_HEAP_ALIGNMENT - 1u)
        || state > UINTPTR_MAX - sizeof(*heap)) {
        return M1_HEAP_BAD_ARGUMENT;
    }
    aligned = (begin + M1_HEAP_ALIGNMENT - 1u) & ~(uintptr_t)FLAG_MASK;
    leading = (size_t)(aligned - begin);
    if (leading > bytes) {
        return M1_HEAP_BAD_ARGUMENT;
    }
    usable = (bytes - leading) & ~FLAG_MASK;
    if (usable < MIN_BLOCK_BYTES
        || ranges_overlap(state, sizeof(*heap), begin, bytes)) {
        return M1_HEAP_BAD_ARGUMENT;
    }
    heap->arena_address = aligned;
    heap->arena_bytes = usable;
    heap->signature = state_signature(heap);
    initial.span_flags = usable;
    initial.previous_span = 0;
    initial.requested = 0;
    initial.seal = 0;
    write_block(heap, 0, initial);
    return M1_HEAP_OK;
}

void *m1_heap_alloc(m1_heap *heap, size_t size)
{
    size_t need;
    size_t offset = 0;
    if (size == 0 || size > SIZE_MAX - (M1_HEAP_ALIGNMENT - 1u)
        || m1_heap_validate(heap) != M1_HEAP_OK) {
        return NULL;
    }
    need = (size + M1_HEAP_ALIGNMENT - 1u) & ~FLAG_MASK;
    if (need > SIZE_MAX - HEADER_BYTES) {
        return NULL;
    }
    need += HEADER_BYTES;
    while (offset < heap->arena_bytes) {
        block_info block = read_block(heap, offset);
        size_t span = block.span_flags & ~FLAG_MASK;
        if ((block.span_flags & ALLOCATED) == 0 && span >= need) {
            size_t remainder = span - need;
            if (remainder >= MIN_BLOCK_BYTES) {
                block_info split;
                size_t following = offset + span;
                split.span_flags = remainder;
                split.previous_span = need;
                split.requested = 0;
                split.seal = 0;
                write_block(heap, offset + need, split);
                if (following < heap->arena_bytes) {
                    block_info next = read_block(heap, following);
                    next.previous_span = remainder;
                    write_block(heap, following, next);
                }
                span = need;
            }
            block.span_flags = span | ALLOCATED;
            block.requested = size;
            write_block(heap, offset, block);
            return (void *)(heap->arena_address + offset + HEADER_BYTES);
        }
        offset += span;
    }
    return NULL;
}

int m1_heap_free(m1_heap *heap, void *pointer)
{
    uintptr_t address = (uintptr_t)pointer;
    size_t offset = 0;
    int status = m1_heap_validate(heap);
    if (status != M1_HEAP_OK || pointer == NULL) {
        return status;
    }
    if (address < heap->arena_address + HEADER_BYTES
        || address >= heap->arena_address + heap->arena_bytes) {
        return M1_HEAP_INVALID_POINTER;
    }
    while (offset < heap->arena_bytes) {
        block_info block = read_block(heap, offset);
        size_t span = block.span_flags & ~FLAG_MASK;
        if (address == heap->arena_address + offset + HEADER_BYTES) {
            size_t next_offset = offset + span;
            size_t merged_offset = offset;
            size_t merged_span = span;
            if ((block.span_flags & ALLOCATED) == 0) {
                return M1_HEAP_DOUBLE_FREE;
            }
            if (offset != 0) {
                size_t previous_offset = offset - block.previous_span;
                block_info previous = read_block(heap, previous_offset);
                if ((previous.span_flags & ALLOCATED) == 0) {
                    merged_offset = previous_offset;
                    merged_span += block.previous_span;
                    block.previous_span = previous.previous_span;
                }
            }
            if (next_offset < heap->arena_bytes) {
                block_info next = read_block(heap, next_offset);
                if ((next.span_flags & ALLOCATED) == 0) {
                    size_t next_span = next.span_flags & ~FLAG_MASK;
                    merged_span += next_span;
                    next_offset += next_span;
                }
            }
            block.span_flags = merged_span;
            block.requested = 0;
            write_block(heap, merged_offset, block);
            if (next_offset < heap->arena_bytes) {
                block_info next = read_block(heap, next_offset);
                next.previous_span = merged_span;
                write_block(heap, next_offset, next);
            }
            return M1_HEAP_OK;
        }
        offset += span;
    }
    return M1_HEAP_INVALID_POINTER;
}

size_t m1_heap_allocation_size(const m1_heap *heap, const void *pointer)
{
    size_t offset=0;
    uintptr_t address=(uintptr_t)pointer;
    if(pointer==NULL || m1_heap_validate(heap)!=M1_HEAP_OK)return 0;
    while(offset<heap->arena_bytes) {
        block_info block=read_block(heap,offset);
        if(address==heap->arena_address+offset+HEADER_BYTES)
            return (block.span_flags&ALLOCATED)!=0?block.requested:0;
        offset+=block.span_flags&~FLAG_MASK;
    }
    return 0;
}

int m1_heap_get_stats(const m1_heap *heap, m1_heap_stats *stats)
{
    size_t offset = 0;
    size_t free_bytes = 0;
    size_t largest = 0;
    size_t allocated_blocks = 0;
    size_t free_blocks = 0;
    size_t requested_bytes = 0;
    uintptr_t output = (uintptr_t)stats;
    int status;
    if (stats == NULL || output > UINTPTR_MAX - sizeof(*stats)) {
        return M1_HEAP_BAD_ARGUMENT;
    }
    status = m1_heap_validate(heap);
    if (status != M1_HEAP_OK) {
        return status;
    }
    if (ranges_overlap(output, sizeof(*stats), heap->arena_address,
                       heap->arena_bytes)
        || ranges_overlap(output, sizeof(*stats), (uintptr_t)heap,
                          sizeof(*heap))) {
        return M1_HEAP_BAD_ARGUMENT;
    }
    while (offset < heap->arena_bytes) {
        block_info block = read_block(heap, offset);
        size_t span = block.span_flags & ~FLAG_MASK;
        if ((block.span_flags & ALLOCATED) == 0) {
            size_t payload = span - HEADER_BYTES;
            free_bytes += payload;
            if (payload > largest) {
                largest = payload;
            }
            ++free_blocks;
        } else {
            requested_bytes += block.requested;
            ++allocated_blocks;
        }
        offset += span;
    }
    stats->arena_bytes = heap->arena_bytes;
    stats->capacity_bytes = heap->arena_bytes - HEADER_BYTES;
    stats->total_free_bytes = free_bytes;
    stats->largest_free_bytes = largest;
    stats->allocated_blocks = allocated_blocks;
    stats->free_blocks = free_blocks;
    stats->allocated_bytes = requested_bytes;
    return M1_HEAP_OK;
}
