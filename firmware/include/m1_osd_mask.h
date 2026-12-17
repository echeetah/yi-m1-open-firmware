/* SPDX-License-Identifier: MIT */
#ifndef M1_OSD_MASK_H
#define M1_OSD_MASK_H

#include <stdint.h>

enum m1_osd_mask_status {
    M1_OSD_MASK_OK = 0,
    M1_OSD_MASK_INVALID_SELECTOR = -1,
    M1_OSD_MASK_BAD_OUTPUT = -2
};

/* Pure, host-testable model of the saved 0x38788 selector arithmetic.
 * current_mask is the value represented by 0x2151ec's return at this call;
 * gate_a and gate_b represent the two runtime bytes read by the saved code.
 * No hardware or RTOS function is called. This does not implement 0x2152d8
 * or promise any HDMI/overlay effect.
 *
 * On a valid selector (0..3), writes the mask that the saved gate passes to
 * 0x2152d8 and returns OK. On an invalid selector, leaves *output unchanged
 * and returns INVALID_SELECTOR. A null output returns BAD_OUTPUT.
 */
int m1_osd_mask_transform(uint32_t selector, uint32_t current_mask,
                          uint8_t gate_a, uint8_t gate_b,
                          uint32_t *output);

#endif
