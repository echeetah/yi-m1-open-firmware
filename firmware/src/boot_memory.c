/* SPDX-License-Identifier: MIT
 * Own implementation of the memory-visible startup contract at 0x2038..2088.
 * The first-32-byte probe is deliberate: it preserves observed warm-entry
 * behavior, including leaving later dirty bytes when that prefix is all zero.
 */
#include "m1_boot.h"

void m1_zero_range(uint32_t begin, uint32_t end)
{
    while (begin < end) {
        *(volatile uint8_t *)(uintptr_t)begin = 0;
        ++begin;
    }
}

void m1_boot_prepare_memory(void)
{
    volatile const uint32_t *probe = (volatile const uint32_t *)(uintptr_t)M1_BSS_BEGIN;
    uint32_t nonzero = 0;
    unsigned index;
    for (index = 0; index < 8; ++index)
        nonzero |= probe[index];
    if (nonzero)
        m1_zero_range(M1_BSS_BEGIN, M1_BSS_END);
    *(volatile uint32_t *)(uintptr_t)M1_ARENA_BEGIN_SLOT = M1_ARENA_BEGIN;
    *(volatile uint32_t *)(uintptr_t)M1_ARENA_END_SLOT = M1_ARENA_END;
}
