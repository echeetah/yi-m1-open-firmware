/* SPDX-License-Identifier: MIT */
.syntax unified
.arch armv5te
.arm
.text
.global sem_irq_window
.type sem_irq_window,%function
sem_irq_window:
    nop
    bx lr
.global sem_done
.type sem_done,%function
sem_done:
    b sem_done
.section .note.GNU-stack,"",%progbits
