/* SPDX-License-Identifier: MIT
 * Direct-call SVC context switch, reconstructed from the observed ARM flow.
 * Global storage and the minimal switch descriptor use our own ABI. The frame
 * and mask semantics follow the observed factory contract. No vendor bytes or
 * upstream kernel assembler are embedded. Eligibility is the caller's duty.
 */
#include "m1_context_offsets.h"
.syntax unified
.arch armv5te
.arm
.section .text.m1_dispatch,"ax",%progbits
.global m1_dispatch_start
.type m1_dispatch_start,%function
m1_dispatch_start:
    mov sp, r0
    ldr r12, =m1_dispatch_disabled
    mov r0, #1
    str r0, [r12]
    ldr r4, =m1_dispatch_current
    mov r0, #0
    str r0, [r4]
    msr cpsr_c, #0x13
    b .Lselect
.size m1_dispatch_start, .-m1_dispatch_start

.global m1_dispatch
.type m1_dispatch,%function
m1_dispatch:
    push {r12, lr}
    mrs r12, cpsr
    bic r12, r12, #0xc0
    push {r12}
    push {lr}
.global m1_dispatch_from_exception
.hidden m1_dispatch_from_exception
m1_dispatch_from_exception:
    /* Internal entry: SVC stack already holds LR, CPSR, r12, continuation. */
    ldr r12, =m1_dispatch_disabled
    mov lr, #1
    str lr, [r12]
    msr cpsr_c, #0x13
    ldr r12, =m1_dispatch_context_mode
    ldr r12, [r12]
    sub sp, sp, #M1_FRAME_SVC_LR
    stmia sp, {r0-r14}^
    ldr r4, =m1_dispatch_current
    mov r0, #0
    ldr r8, [r4]
    str sp, [r8, #M1_SWITCH_SAVED_FRAME]
    str r0, [r4]
.Lselect:
    ldr r5, =m1_dispatch_next
    ldr r6, =m1_dispatch_idle_blocked
.Lretry:
    msr cpsr_c, #0xd3
    ldr r8, [r5]
    cmp r8, #0
    bne .Lrestore
    ldr r12, [r6]
    cmp r12, #0
    bleq m1_dispatch_idle
    msr cpsr_c, #0x13
    b .Lretry
.Lrestore:
    str r8, [r4]
    ldr sp, [r8, #M1_SWITCH_SAVED_FRAME]
    ldr r12, =m1_dispatch_disabled
    mov lr, #0
    str lr, [r12]
    ldmia sp, {r0-r14}^
    nop
    add sp, sp, #M1_FRAME_SVC_LR
    ldr lr, =m1_dispatch_context_mode
    str r12, [lr]
    pop {lr}
    pop {r12}
    msr spsr_cxsf, r12
    ldmia sp!, {r12, pc}^
.size m1_dispatch, .-m1_dispatch
.ltorg

.global m1_dispatch_idle
.type m1_dispatch_idle,%function
m1_dispatch_idle:
    bx lr
.size m1_dispatch_idle, .-m1_dispatch_idle
.section .note.GNU-stack,"",%progbits
