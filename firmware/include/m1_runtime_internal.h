/* SPDX-License-Identifier: MIT
 * Internal single-core scheduler bridge. Caller holds I/F masks.
 */
#ifndef M1_RUNTIME_INTERNAL_H
#define M1_RUNTIME_INTERNAL_H
#include "m1_task.h"
m1_task *m1_runtime_current(void);
int m1_runtime_task_context(void);
void m1_runtime_leave(uint32_t previous_masks);
#endif
