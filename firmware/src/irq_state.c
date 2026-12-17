/* SPDX-License-Identifier: MIT */
#include "m1_irq.h"

volatile uint32_t m1_irq_primary[M1_IRQ_TABLE_SIZE];
volatile uint32_t m1_irq_secondary_table[M1_IRQ_TABLE_SIZE];
volatile uint32_t m1_irq_depth;

int m1_irq_bind(uint32_t index, const m1_irq_binding *binding)
{
    uint32_t previous, handler;
    if (index >= M1_IRQ_TABLE_SIZE) {
        return -17;
    }
    if (binding != 0 && (binding->attributes & ~UINT32_C(1)) != 0) {
        return -11;
    }
    previous = m1_irq_save();
    if (binding == 0) {
        m1_irq_primary[index] = 0;
        m1_irq_secondary_table[index] = 0;
    } else {
        handler = binding->handler;
        if ((binding->attributes & 1) != 0) {
            m1_irq_secondary_table[index] = handler;
            handler = (uint32_t)(uintptr_t)(index < M1_IRQ_HARDWARE_SIZE
                      ? m1_irq_wrapper : m1_irq_wrapper_preframed);
        }
        m1_irq_primary[index] = handler;
    }
    m1_irq_restore_masks(previous);
    return 0;
}
