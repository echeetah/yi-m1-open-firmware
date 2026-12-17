/* SPDX-License-Identifier: MIT
 * Reconstructed startup component. Requires IPL-established initialized memory.
 * Platform constants are observed v3.2-int addresses, not a general SoC map.
 */
#ifndef M1_BOOT_H
#define M1_BOOT_H
#include <stdint.h>

#define M1_BSS_BEGIN UINT32_C(0xc1400000)
#define M1_BSS_END UINT32_C(0xc15bc1fc)
#define M1_ARENA_BEGIN_SLOT UINT32_C(0xc15cb6dc)
#define M1_ARENA_END_SLOT UINT32_C(0xc15cb6e0)
#define M1_ARENA_BEGIN UINT32_C(0xc16d7ba0)
#define M1_ARENA_END UINT32_C(0xc18120a0)

/* Byte stores intentionally implement RAM semantics, not MMIO access widths. */
void m1_zero_range(uint32_t begin, uint32_t end);
void m1_boot_prepare_memory(void);
void m1_stage2(void);

/* CP15 routines follow the observed ARM946-like contract; hardware unverified. */
void m1_tcm_prepare(void);
void m1_mpu_prepare(void);
/* Required real kernel implementation; the fixture supplies a test stop only. */
void m1_kernel_entry(void) __attribute__((noreturn));
#endif
