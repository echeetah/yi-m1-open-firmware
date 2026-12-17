/* SPDX-License-Identifier: MIT */
#ifndef M1_DISPATCH_H
#define M1_DISPATCH_H
#include "m1_context.h"

/* Our own minimal switch descriptor. This is NOT the vendor TCB: its saved
 * frame is at offset 0, whereas the observed vendor TCB uses offset 0x70.
 * A future scheduler owns task lifecycle and all other task metadata.
 */
typedef struct m1_switch_task {
    uint32_t saved_frame;
} m1_switch_task;
_Static_assert(offsetof(m1_switch_task, saved_frame) == M1_SWITCH_SAVED_FRAME,
               "switch descriptor frame offset");

extern m1_switch_task * volatile m1_dispatch_current;
extern m1_switch_task * volatile m1_dispatch_next;
extern volatile uint32_t m1_dispatch_disabled;
extern volatile uint32_t m1_dispatch_context_mode;
extern volatile uint32_t m1_dispatch_idle_blocked;

/* Direct ARM call from privileged SVC mode with nonnull current task and a
 * writable current SVC stack. Caller has already checked scheduling eligibility
 * and excluded interrupts. This saves all task registers, enables interrupts
 * during selection, and eventually returns when this task is selected again.
 * Saved CPSR intentionally clears BOTH IRQ/FIQ mask bits, as factory does.
 * No FIQ-banked registers, per-task SPSRs, FPU, MPU or MMU context is switched.
 */
void m1_dispatch(void);

/* First entry also requires privileged ARM SVC mode. It discards the incoming
 * stack/current task. bootstrap_stack_top
 * must name an aligned writable SVC stack. A valid fully initialized next frame
 * must be supplied, or an interrupt must eventually publish a runnable task.
 */
_Noreturn void m1_dispatch_start(uint32_t bootstrap_stack_top);

/* Exact factory idle-hook behavior is a no-op; no low-power instruction or
 * hardware behavior is inferred. The selection loop has an unmasked window.
 */
void m1_dispatch_idle(void);
#endif
