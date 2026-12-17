/* SPDX-License-Identifier: MIT */
#include "m1_context.h"

int m1_context_seed(m1_arm_task_frame *frame, uint32_t entry,
                    uint32_t start_argument, uint32_t extended_information)
{
    if (frame == NULL) {
        return M1_CONTEXT_BAD_ARGUMENT;
    }
    frame->r[0] = start_argument;
    frame->r[1] = extended_information;
    frame->context_mode = 0;
    frame->cpsr = (entry & UINT32_C(1)) != 0
                ? M1_CONTEXT_CPSR_THUMB_SVC : M1_CONTEXT_CPSR_ARM_SVC;
    frame->pc = entry & ~UINT32_C(1);
    return M1_CONTEXT_OK;
}
