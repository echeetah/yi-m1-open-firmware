/* SPDX-License-Identifier: MIT */
.syntax unified
.arch armv5te
.arm
.section .text.m1_task_runtime,"ax",%progbits
.global m1_task_bootstrap_retire
.hidden m1_task_bootstrap_retire
.type m1_task_bootstrap_retire,%function
m1_task_bootstrap_retire:
    msr cpsr_c, #0xd3
    mov sp, r0
    mov r0, r1
    mov r1, r2
    b m1_task_finish_retirement
.size m1_task_bootstrap_retire, .-m1_task_bootstrap_retire
.global m1_task_return_trampoline
.type m1_task_return_trampoline,%function
m1_task_return_trampoline:
    b m1_task_exit
.size m1_task_return_trampoline, .-m1_task_return_trampoline
.section .note.GNU-stack,"",%progbits
