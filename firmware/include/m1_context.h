/* SPDX-License-Identifier: MIT */
#ifndef M1_CONTEXT_H
#define M1_CONTEXT_H

#include <stddef.h>
#include <stdint.h>
#include "m1_context_offsets.h"

#define M1_CONTEXT_BYTES UINT32_C(0x4c)
#define M1_CONTEXT_WORDS 19u
#define M1_CONTEXT_CPSR_ARM_SVC UINT32_C(0x13)
#define M1_CONTEXT_CPSR_THUMB_SVC UINT32_C(0x33)
/* Only these words are written by create-context + task-start observations.
 * In particular restore_r12 is NOT known to be zero at first task entry. */
#define M1_CONTEXT_SEEDED_WORD_MASK UINT32_C(0x51003)

/* Wire/frame layout, not a complete TCB. The dispatcher first restores the
 * user-bank register set, then svc_lr/CPSR, then restore_r12 and PC.
 * Words not seeded below retain caller-owned bytes; firmware did not initialize
 * them in the reviewed bootstrap path. Reading them as initialized is invalid.
 */
typedef struct m1_arm_task_frame {
    uint32_t r[12];             /* 0x00..0x2c: r0..r11 */
    uint32_t context_mode;      /* 0x30: transient IP -> RAM C15CB6D8 */
    uint32_t user_sp;           /* 0x34: user-bank SP, unknown initially */
    uint32_t user_lr;           /* 0x38: user-bank LR, unknown initially */
    uint32_t svc_lr;            /* 0x3c */
    uint32_t cpsr;              /* 0x40, copied into SPSR before exception return */
    uint32_t restore_r12;       /* 0x44, final r12 restore: unknown on first start */
    uint32_t pc;                /* 0x48 */
} m1_arm_task_frame;

_Static_assert(sizeof(m1_arm_task_frame) == M1_FRAME_SIZE, "ARM frame size");
_Static_assert(offsetof(m1_arm_task_frame, context_mode) == M1_FRAME_MODE, "context-mode offset");
_Static_assert(offsetof(m1_arm_task_frame, user_sp) == M1_FRAME_USER_SP, "user SP offset");
_Static_assert(offsetof(m1_arm_task_frame, user_lr) == M1_FRAME_USER_LR, "user LR offset");
_Static_assert(offsetof(m1_arm_task_frame, svc_lr) == M1_FRAME_SVC_LR, "SVC LR offset");
_Static_assert(offsetof(m1_arm_task_frame, cpsr) == M1_FRAME_CPSR, "CPSR offset");
_Static_assert(offsetof(m1_arm_task_frame, restore_r12) == M1_FRAME_R12, "r12 restore offset");
_Static_assert(offsetof(m1_arm_task_frame, pc) == M1_FRAME_PC, "PC offset");

enum { M1_CONTEXT_OK = 0, M1_CONTEXT_BAD_ARGUMENT = -1 };

/* Apply exactly the five known frame words; preserve the other fourteen.
 * This does not install an exit trampoline, set an arbitrary LR/SP, allocate a
 * stack, validate entry memory, or switch CPU context. Caller supplies aligned,
 * writable storage and must handle all other words before hardware execution.
 */
int m1_context_seed(m1_arm_task_frame *frame, uint32_t entry,
                    uint32_t start_argument, uint32_t extended_information);

#endif
