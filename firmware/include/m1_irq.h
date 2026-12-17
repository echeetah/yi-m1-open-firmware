/* SPDX-License-Identifier: MIT */
#ifndef M1_IRQ_H
#define M1_IRQ_H
#include <stdint.h>

#define M1_IRQ_TABLE_SIZE 256u
#define M1_IRQ_HARDWARE_SIZE 128u
#define M1_IRQ_RESERVED_INDEX 31u

/* Raw primary handlers use an exception-specific ABI, NOT ordinary C ABI:
 * preserve r0-r2/r4-r11/SP and return through incoming LR in IRQ mode.
 * Wrapped secondary handlers can clobber AAPCS caller-saved registers, must
 * return in IRQ mode with balanced stack, and receive (index,&saved_status).
 * Caller-supplied secondary must preserve an 8-byte IRQ stack alignment.
 */
typedef void (*m1_irq_secondary)(uint32_t index, uint32_t *saved_status);
typedef struct m1_irq_binding {
    uint32_t attributes;   /* 0 raw primary; 1 wrapped secondary */
    uint32_t handler;      /* 32-bit ARM/Thumb entry; no address validity proof */
} m1_irq_binding;

extern volatile uint32_t m1_irq_primary[M1_IRQ_TABLE_SIZE];
extern volatile uint32_t m1_irq_secondary_table[M1_IRQ_TABLE_SIZE];
extern volatile uint32_t m1_irq_depth;

/* Publish/clear a binding under IRQ/FIQ exclusion. Does not implicitly schedule
 * tasks, enable controller lines, install vectors, or initialize the SoC.
 * NULL descriptor clears both tables, as observed. Attribute validation matches
 * the observed packet; a NULL handler is not validated by this low-level API.
 * Indices128..255 belong to a separate preframed software ABI, not HW delivery.
 */
int m1_irq_bind(uint32_t index, const m1_irq_binding *binding);
uint32_t m1_irq_save(void);
void m1_irq_restore_masks(uint32_t saved_cpsr);

/* Vector entry requires hardware-equivalent ARM IRQ mode, LR_irq=PC+4,
 * SPSR_irq=interrupted CPSR, initialized IRQ/SVC stacks, installed bindings,
 * IRQ stack top aligned to8 bytes, and controller base established as 0x22800000. No FIQ-vector support here.
 * IRQ return may switch only with valid current when guard/depth/masks permit.
 */
/* These three addresses have exception-entry ABI; never call them from C. */
void m1_irq_entry(void);
void m1_irq_wrapper(void);
void m1_irq_wrapper_preframed(void);
#endif
