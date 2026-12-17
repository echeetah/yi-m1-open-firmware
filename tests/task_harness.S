/* SPDX-License-Identifier: MIT */
.syntax unified
.arch armv5te
.arm
.section .text.test_done,"ax",%progbits
.global test_task_done
.type test_task_done,%function
test_task_done:
    b test_task_done
.size test_task_done, .-test_task_done
.section .note.GNU-stack,"",%progbits
