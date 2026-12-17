/* SPDX-License-Identifier: MIT */
#include "m1_dispatch.h"

m1_switch_task * volatile m1_dispatch_current;
m1_switch_task * volatile m1_dispatch_next;
volatile uint32_t m1_dispatch_disabled;
volatile uint32_t m1_dispatch_context_mode;
volatile uint32_t m1_dispatch_idle_blocked;
