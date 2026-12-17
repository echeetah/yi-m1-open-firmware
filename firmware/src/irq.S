/* SPDX-License-Identifier: MIT
 * Reconstructed ARM IRQ entry, wrapped callback, deferred-switch gate and
 * banked exception return. State uses our own symbols/descriptor ABI.
 * Controller accesses implement observed reads/complement writes; actual
 * silicon acknowledgement, priority, line enables and vector mapping remain
 * platform integration requirements. There is no FIQ vector implementation.
 */
.syntax unified
.arch armv5te
.arm
.section .text.m1_irq,"ax",%progbits
.global m1_irq_entry
.type m1_irq_entry,%function
m1_irq_entry:
    sub lr, lr, #4
    push {lr}
    push {r12}
    mrs r12, spsr
    push {r12}
    push {r3}
    push {r0-r2}
    bl m1_irq_controller_index
    push {r0}
    bl m1_irq_controller_ack
    pop {lr}
    pop {r0-r2}
    cmp lr, #31
    beq .Lraw_return
    ldr r12, =m1_irq_primary
    add r12, r12, lr, lsl #2
    ldr r3, [r12]
    adr lr, .Lraw_return
    bx r3
.Lraw_return:
    ldr lr, [sp, #12]
    swp r3, lr, [sp]
    bl m1_irq_return
.size m1_irq_entry, .-m1_irq_entry

.global m1_irq_wrapper_preframed
.type m1_irq_wrapper_preframed,%function
m1_irq_wrapper_preframed:
    push {r3}
    b .Lwrapped
.size m1_irq_wrapper_preframed, .-m1_irq_wrapper_preframed
.global m1_irq_wrapper
.type m1_irq_wrapper,%function
m1_irq_wrapper:
    mrs lr, cpsr
    and lr, lr, #0x1f
    cmp lr, #0x13
    pusheq {r3}
.Lwrapped:
    push {r0-r2}
    ldr r3, =m1_irq_primary
    sub r3, r12, r3
    lsr r0, r3, #2
    add r1, sp, #16
    mrs r2, cpsr
    msr cpsr_c, #0xd2
    push {r2, lr}
    push {r12}
    ldr r12, =m1_irq_depth
    ldr lr, [r12]
    add lr, lr, #1
    str lr, [r12]
    ldr r12, =m1_irq_secondary_table
    ldr r12, [r12, r3]
    adr lr, .Lcallback_return
    bx r12
.Lcallback_return:
    pop {r12}
    pop {r2, r3}
    orr r2, r2, #0xc0
    msr cpsr_c, r2
    ldr r12, =m1_irq_depth
    ldr lr, [r12]
    sub lr, lr, #1
    str lr, [r12]
    pop {r0-r2}
    swp r3, r3, [sp]
    bl m1_irq_return
.size m1_irq_wrapper, .-m1_irq_wrapper

.global m1_irq_return
.hidden m1_irq_return
.type m1_irq_return,%function
m1_irq_return:
    mrs r12, cpsr
    and lr, r12, #0x1f
    cmp lr, #0x13
    beq .Lsvc_tail
    msr cpsr_fc, #0xd3
    push {r4-r6}
    push {lr}
    push {r2}
    add r2, sp, #4
    msr cpsr_fc, r12
    orr r12, r12, #0xc0
    bic r12, r12, #0x20
    cmp lr, #0x11
    msr cpsr_c, r12
    pop {r12, lr}
    str lr, [r2, #4]
    pop {r12, lr}
    strne r12, [r2, #8]
    str lr, [r2, #12]
    msr cpsr_c, #0xd3
    pop {r2}
    b .Lgate
.Lsvc_tail:
    msr cpsr_c, #0xd3
.Lgate:
    ldr r12, =m1_irq_depth
    ldr r12, [r12]
    cmp r12, #0
    bne .Lexception_return
    ldr r12, =m1_dispatch_disabled
    ldr r12, [r12]
    cmp r12, #0
    bne .Lexception_return
    ldr r12, [sp, #4]
    tst r12, #0xc0
    bne .Lexception_return
    ldr r12, =m1_dispatch_current
    ldr lr, =m1_dispatch_next
    ldr r12, [r12]
    ldr lr, [lr]
    cmp r12, lr
    bne m1_dispatch_from_exception
.Lexception_return:
    pop {lr}
    pop {r12}
    msr spsr_cxsf, r12
    ldmia sp!, {r12, pc}^
.size m1_irq_return, .-m1_irq_return
.ltorg

.global m1_irq_controller_index
.type m1_irq_controller_index,%function
m1_irq_controller_index:
    ldr r1, =0x22800000
    ldr r0, [r1]
    and r0, r0, #127
    bx lr
.size m1_irq_controller_index, .-m1_irq_controller_index

.global m1_irq_controller_ack
.type m1_irq_controller_ack,%function
m1_irq_controller_ack:
    /* Entry index already masked to7bits; all four observed ACK banks. */
    mrs r12, cpsr
    orr r1, r12, #0xc0
    msr cpsr_c, r1
    lsr r1, r0, #5
    and r3, r0, #31
    mov r2, #1
    mvn r3, r2, lsl r3
    ldr r2, =0x22800004
    str r3, [r2, r1, lsl #2]
    mrs r1, cpsr
    bic r1, r1, #0xc0
    and r12, r12, #0xc0
    orr r1, r1, r12
    msr cpsr_c, r1
    bx lr
.size m1_irq_controller_ack, .-m1_irq_controller_ack

.global m1_irq_save
.type m1_irq_save,%function
m1_irq_save:
    mrs r0, cpsr
    orr r1, r0, #0xc0
    msr cpsr_c, r1
    bx lr
.size m1_irq_save, .-m1_irq_save
.global m1_irq_restore_masks
.type m1_irq_restore_masks,%function
m1_irq_restore_masks:
    mrs r1, cpsr
    bic r1, r1, #0xc0
    and r0, r0, #0xc0
    orr r1, r1, r0
    msr cpsr_c, r1
    bx lr
.size m1_irq_restore_masks, .-m1_irq_restore_masks
.ltorg
.section .note.GNU-stack,"",%progbits
