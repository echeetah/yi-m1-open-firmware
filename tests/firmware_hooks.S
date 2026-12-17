/* Test-only kernel stop point. Real TCM/MPU code is linked separately. */
.syntax unified
.arch armv5te
.arm
.section .text.test_hooks,"ax",%progbits
.global m1_kernel_entry
.type m1_kernel_entry,%function
m1_kernel_entry:
    b m1_kernel_entry
.size m1_kernel_entry, .-m1_kernel_entry
.section .note.GNU-stack,"",%progbits
