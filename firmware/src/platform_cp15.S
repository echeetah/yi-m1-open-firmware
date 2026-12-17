/* SPDX-License-Identifier: MIT
 * Original source implementing the statically reconstructed CP15 startup
 * contract. ARMv5TE is an instruction target, not positive CPU identification.
 * This privileged backend has NOT been run on a camera. Its CP15 interpretation
 * assumes the observed ARM946-like MPU/TCM interface.
 *
 * Register-size arithmetic deliberately uses ARM register shifts. In particular
 * a TCM size code below 3 produces zero length, yet the observed do/while loops
 * still perform their first 32-byte transfer. Do not silently turn those loops
 * into guarded C loops or replace dynamic lengths with board guesses.
 */
.syntax unified
.arch armv5te
.arm
.section .text.m1_platform_cp15,"ax",%progbits
.align 2

.global m1_tcm_prepare
.type m1_tcm_prepare,%function
m1_tcm_prepare:
    /* Ten saved words: preserve r4-r11 and 8-byte alignment at every BL. */
    push {r4-r11, r12, lr}
    bl m1_irq_lock
    mov r11, r0

    mrc p15, 0, r0, c1, c0, 0
    bic r0, r0, #0x50000
    mcr p15, 0, r0, c1, c0, 0
    bl m1_tcm_initial_regions

    /* CP15 returns the two size encodings; program their visible regions. */
    mrc p15, 0, r0, c0, c0, 2
    and r1, r0, #0x3c0
    mov r1, r1, lsr #5
    mcr p15, 0, r1, c9, c1, 1
    and r0, r0, #0x3c0000
    mov r0, r0, lsr #17
    orr r2, r0, #0x28000000
    mcr p15, 0, r2, c9, c1, 0

    /* Bytes = (1 << (code - 3)) << 12, using register-shift semantics. */
    mov r1, r1, lsr #1
    sub r1, r1, #3
    mov r3, #1
    mov r1, r3, lsl r1
    mov r10, r1, lsl #12
    mov r2, r0, lsr #1
    sub r2, r2, #3
    mov r2, r3, lsl r2
    mov r9, r2, lsl #12

    mov r0, #0x28000000
    add r1, r0, r9
    mrc p15, 0, r2, c1, c0, 0
    orr r2, r2, #0x30000
    mcr p15, 0, r2, c1, c0, 0
    mov r2, #0
    mov r3, #0
    mov r4, #0
    mov r5, #0
    mov r6, #0
    mov r7, #0
    mov r8, #0
    mov r9, #0
m1_dtcm_zero_loop:
    stmia r0!, {r2-r9}
    cmp r1, r0
    bgt m1_dtcm_zero_loop

    /* Load-mode reads backing memory; writes fill ITCM at the same address. */
    mov r0, #0
    add r1, r0, r10
    mrc p15, 0, r2, c1, c0, 0
    orr r2, r2, #0xc0000
    mcr p15, 0, r2, c1, c0, 0
m1_itcm_copy_loop:
    ldmia r0, {r2-r9}
    stmia r0!, {r2-r9}
    cmp r1, r0
    bgt m1_itcm_copy_loop

    mrc p15, 0, r0, c1, c0, 0
    bic r0, r0, #0xf0000
    orr r0, r0, #0x50000
    mcr p15, 0, r0, c1, c0, 0
    bl m1_cache_clean_invalidate_indices
    bl m1_disable_regions_and_caches
    mov r0, r11
    bl m1_irq_restore
    pop {r4-r11, r12, pc}
.size m1_tcm_prepare, .-m1_tcm_prepare

.global m1_mpu_prepare
.type m1_mpu_prepare,%function
m1_mpu_prepare:
    push {r4, lr}
    bl m1_irq_lock
    mov r4, r0
    bl m1_disable_regions_and_caches

    mov r3, #0x3f
    mcr p15, 0, r3, c6, c0, 0
    mov r3, #0x37
    mcr p15, 0, r3, c6, c1, 0
    mov r3, #0x4000003b
    mcr p15, 0, r3, c6, c2, 0
    mov r3, #0x8000003b
    mcr p15, 0, r3, c6, c3, 0
    mov r3, #0xc000003b
    mcr p15, 0, r3, c6, c4, 0
    mov r3, #0x17
    mcr p15, 0, r3, c6, c5, 0
    mov r3, #0
    mcr p15, 0, r3, c6, c6, 0
    mcr p15, 0, r3, c6, c7, 0

    ldr r1, =0x00633363
    mcr p15, 0, r1, c5, c0, 2
    mcr p15, 0, r1, c5, c0, 3
    mov r1, #0x12
    mcr p15, 0, r1, c2, c0, 0
    mcr p15, 0, r1, c2, c0, 1
    mcr p15, 0, r1, c3, c0, 0
    mrc p15, 0, r3, c1, c0, 0
    orr r3, r3, #0x1000
    orr r3, r3, #5
    mcr p15, 0, r3, c1, c0, 0
    mov r3, #0
    mcr p15, 0, r3, c7, c5, 0
    mcr p15, 0, r3, c7, c6, 0

    mov r0, r4
    bl m1_irq_restore
    pop {r4, pc}
.size m1_mpu_prepare, .-m1_mpu_prepare

/* Leaf helpers change only AAPCS caller-saved registers. */
.type m1_irq_lock,%function
m1_irq_lock:
    mrs r0, cpsr
    orr r12, r0, #0xc0
    msr cpsr_c, r12
    bx lr
.size m1_irq_lock, .-m1_irq_lock

.type m1_irq_restore,%function
m1_irq_restore:
    and r3, r0, #0xc0
    mrs r0, cpsr
    bic r2, r0, #0xc0
    orr r2, r2, r3
    msr cpsr_c, r2
    bx lr
.size m1_irq_restore, .-m1_irq_restore

.type m1_disable_regions_and_caches,%function
m1_disable_regions_and_caches:
    mrc p15, 0, r3, c1, c0, 0
    bic r3, r3, #0x1000
    bic r3, r3, #5
    mcr p15, 0, r3, c1, c0, 0
    bx lr
.size m1_disable_regions_and_caches, .-m1_disable_regions_and_caches

.type m1_tcm_initial_regions,%function
m1_tcm_initial_regions:
    push {r4, lr}
    bl m1_disable_regions_and_caches
    mov r3, #0x3f
    mcr p15, 0, r3, c6, c0, 0
    mov r3, #0x37
    mcr p15, 0, r3, c6, c1, 0
    mov r3, #0
    mcr p15, 0, r3, c6, c2, 0
    mcr p15, 0, r3, c6, c3, 0
    mcr p15, 0, r3, c6, c4, 0
    mcr p15, 0, r3, c6, c5, 0
    mcr p15, 0, r3, c6, c6, 0
    mcr p15, 0, r3, c6, c7, 0
    mov r1, #0x33
    mcr p15, 0, r1, c5, c0, 2
    mcr p15, 0, r1, c5, c0, 3
    mov r1, #0x0a
    mcr p15, 0, r1, c2, c0, 0
    mov r1, #0x1e
    mcr p15, 0, r1, c2, c0, 1
    mov r1, #0x0a
    mcr p15, 0, r1, c3, c0, 0
    mrc p15, 0, r3, c1, c0, 0
    orr r3, r3, #0x1000
    orr r3, r3, #5
    mcr p15, 0, r3, c1, c0, 0
    mov r3, #0
    mcr p15, 0, r3, c7, c5, 0
    mcr p15, 0, r3, c7, c6, 0
    pop {r4, pc}
.size m1_tcm_initial_regions, .-m1_tcm_initial_regions

.type m1_cache_clean_invalidate_indices,%function
m1_cache_clean_invalidate_indices:
    mrs r2, cpsr
    orr r1, r2, #0xc0
    and r0, r2, #0xc0
    msr cpsr_c, r1
    mrc p15, 0, r1, c0, c0, 1
    mov r1, r1, lsr #18
    and r1, r1, #0xf
    mov r12, #0x80
    mov r12, r12, lsl r1
    mov r1, #0
m1_cache_way_loop:
    mov r3, #0
m1_cache_index_loop:
    orr r2, r1, r3
    mcr p15, 0, r2, c7, c14, 2
    add r3, r3, #0x20
    cmp r3, r12
    bne m1_cache_index_loop
    add r1, r1, #0x40000000
    cmp r1, #0
    bne m1_cache_way_loop
    mrs r1, cpsr
    bic r1, r1, #0xc0
    orr r0, r1, r0
    msr cpsr_c, r0
    bx lr
.size m1_cache_clean_invalidate_indices, .-m1_cache_clean_invalidate_indices

.ltorg
.section .note.GNU-stack,"",%progbits
