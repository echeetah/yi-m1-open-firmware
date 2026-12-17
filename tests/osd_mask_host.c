/* SPDX-License-Identifier: MIT */
#include "m1_osd_mask.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static void test_boundary_and_selector_examples(void)
{
    uint32_t out = UINT32_C(0xa5a5a5a5);
    assert(m1_osd_mask_transform(0, 0x3f, 0x3f, 0, &out) == M1_OSD_MASK_OK);
    assert(out == 0);
    assert(m1_osd_mask_transform(0, 0x3f, 0x3f, 0x3f, &out) == M1_OSD_MASK_OK);
    assert(out == 0x3f);
    assert(m1_osd_mask_transform(1, 0, 0, 0x30, &out) == M1_OSD_MASK_OK);
    assert(out == 0x0f);
    assert(m1_osd_mask_transform(2, 0, 0xff, 0, &out) == M1_OSD_MASK_OK);
    assert(out == 0x09);
    assert(m1_osd_mask_transform(3, 0, 0xff, 0, &out) == M1_OSD_MASK_OK);
    assert(out == 0x36);

    out = UINT32_C(0xa5a5a5a5);
    assert(m1_osd_mask_transform(4, 0, 0, 0, &out) == M1_OSD_MASK_INVALID_SELECTOR);
    assert(out == UINT32_C(0xa5a5a5a5));
    assert(m1_osd_mask_transform(UINT32_MAX, 0, 0, 0, &out) ==
           M1_OSD_MASK_INVALID_SELECTOR);
    assert(out == UINT32_C(0xa5a5a5a5));
    assert(m1_osd_mask_transform(0, 0, 0, 0, 0) == M1_OSD_MASK_BAD_OUTPUT);
}

static void test_upper_bits(void)
{
    uint32_t out = 0;
    uint32_t s = UINT32_C(0x800000f0);
    unsigned selector;
    assert(m1_osd_mask_transform(0, s, 0, 0, &out) == M1_OSD_MASK_OK);
    assert(out == (s & 0x3f));
    for (selector = 1; selector <= 3; ++selector) {
        assert(m1_osd_mask_transform(selector, s, 0xff, 0xff, &out) ==
               M1_OSD_MASK_OK);
        assert(out == s);
    }
}

int main(void)
{
    test_boundary_and_selector_examples();
    test_upper_bits();
    puts("{\"status\":\"passed\",\"scenarios\":2}");
    return 0;
}
