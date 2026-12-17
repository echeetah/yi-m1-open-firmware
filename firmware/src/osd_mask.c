/* SPDX-License-Identifier: MIT */
#include "m1_osd_mask.h"

int m1_osd_mask_transform(uint32_t selector, uint32_t current_mask,
                          uint8_t gate_a, uint8_t gate_b,
                          uint32_t *output)
{
    uint32_t a = (uint32_t)gate_a;
    uint32_t b = (uint32_t)gate_b;
    uint32_t addition;

    if (!output) return M1_OSD_MASK_BAD_OUTPUT;
    switch (selector) {
    case 0:
        *output = (current_mask & ~(a & ~b)) & UINT32_C(0x3f);
        return M1_OSD_MASK_OK;
    case 1:
        addition = UINT32_C(0x3f);
        break;
    case 2:
        addition = UINT32_C(0x09);
        break;
    case 3:
        addition = UINT32_C(0x36);
        break;
    default:
        return M1_OSD_MASK_INVALID_SELECTOR;
    }
    *output = current_mask | ((~b) & addition);
    return M1_OSD_MASK_OK;
}
