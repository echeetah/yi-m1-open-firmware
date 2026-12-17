/* SPDX-License-Identifier: MIT */
.syntax unified
.arch armv5te
.arm
.text
.global ipc_irq_window
.type ipc_irq_window,%function
ipc_irq_window:
    nop
    bx lr
.global ipc_done
.type ipc_done,%function
ipc_done:
    b ipc_done
.section .note.GNU-stack,"",%progbits
