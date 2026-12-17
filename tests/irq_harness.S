/* SPDX-License-Identifier: MIT
 * Synthetic handlers used by both isolated guests. No vendor code.
 * Control block C1800000: [next slot pointer, published task, publish flag].
 */
.syntax unified
.arch armv5te
.arm
.section .text,"ax",%progbits
.global test_irq_clobber
.type test_irq_clobber,%function
test_irq_clobber:
    push {r4, lr}
    ldr r4, =0xc1800000
    ldmia r4, {r0-r2}
    cmp r2, #0
    strne r1, [r0]
    ldr r0, =0xdead0000
    ldr r1, =0xdead0001
    ldr r2, =0xdead0002
    ldr r3, =0xdead0003
    ldr r12, =0xdead000c
    ldr lr, =0xdead000e
    pop {r4, pc}
.size test_irq_clobber, .-test_irq_clobber

.global test_irq_raw_valid
.type test_irq_raw_valid,%function
test_irq_raw_valid:
    push {r0-r2, lr}
    ldr r0, =0xdead0000
    ldr r1, =0xdead0001
    ldr r2, =0xdead0002
    ldr r3, =0xdead0003
    ldr r12, =0xdead000c
    pop {r0-r2, pc}
.size test_irq_raw_valid, .-test_irq_raw_valid
.global test_irq_raw_invalid
.type test_irq_raw_invalid,%function
test_irq_raw_invalid:
    ldr r0, =0xdead0000
    ldr r1, =0xdead0001
    ldr r2, =0xdead0002
    ldr r3, =0xdead0003
    ldr r12, =0xdead000c
    bx lr
.size test_irq_raw_invalid, .-test_irq_raw_invalid

.global test_irq_nested
.type test_irq_nested,%function
test_irq_nested:
    push {r4, lr}
    ldr r4, =0xc1800000
    ldmia r4, {r0-r2}
    cmp r2, #0
    strne r1, [r0]
    msr cpsr_c, #0x12
.global test_irq_nested_window
test_irq_nested_window:
    nop
    msr cpsr_c, #0xd2
    ldr r0, =0xdead0000
    ldr r1, =0xdead0001
    ldr r2, =0xdead0002
    ldr r3, =0xdead0003
    ldr r12, =0xdead000c
    pop {r4, pc}
.size test_irq_nested, .-test_irq_nested
.ltorg

.thumb
.thumb_func
.global test_irq_thumb
.type test_irq_thumb,%function
test_irq_thumb:
    movs r0, #90
    movs r1, #91
    movs r2, #92
    movs r3, #93
    bx lr
.size test_irq_thumb, .-test_irq_thumb
.section .note.GNU-stack,"",%progbits
