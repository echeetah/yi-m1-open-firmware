/* SPDX-License-Identifier: MIT
 * Banked-stack setup reconstructed from .text 0x2000..2030. ARMv5TE is an
 * instruction target; it does not identify the camera's actual CPU model.
 */
.syntax unified
.arch armv5te
.arm
.section .text.m1_reset,"ax",%progbits
.global m1_reset
.type m1_reset,%function
m1_reset:
    msr cpsr_c, #0xd1
    ldr sp, =0xc18140a0
    msr cpsr_c, #0xd2
    ldr sp, =0xc18150a0
    msr cpsr_c, #0xd3
    ldr sp, =0xc18160a0
    msr cpsr_c, #0xd7
    ldr sp, =0xc18170a0
    msr cpsr_c, #0xdb
    ldr sp, =0xc18180a0
    msr cpsr_c, #0xdf
    ldr sp, =0xc18190a0
    bl m1_stage2
    b m1_kernel_entry
.size m1_reset, .-m1_reset
.ltorg
.section .note.GNU-stack,"",%progbits
