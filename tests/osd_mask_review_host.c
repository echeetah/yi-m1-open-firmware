/* SPDX-License-Identifier: MIT */
/* Independent bit-by-bit oracle for the clean-room mask calculation. */
#include "m1_osd_mask.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static uint32_t bit_oracle(unsigned selector, uint32_t current,
                           uint8_t a, uint8_t b)
{
    uint32_t result = 0;
    unsigned bit;
    for (bit = 0; bit < 32; ++bit) {
        unsigned source_bit = (current >> bit) & 1u;
        unsigned a_bit = bit < 8 ? ((unsigned)a >> bit) & 1u : 0u;
        unsigned b_bit = bit < 8 ? ((unsigned)b >> bit) & 1u : 0u;
        unsigned permitted = 0;
        unsigned value;
        if (selector == 0) {
            value = bit < 6 && source_bit && (!a_bit || b_bit);
        } else {
            if (bit < 6) {
                permitted = selector == 1 ||
                    (selector == 2 && (bit == 0 || bit == 3)) ||
                    (selector == 3 && (bit == 1 || bit == 2 ||
                                       bit == 4 || bit == 5));
            }
            value = source_bit || (permitted && !b_bit);
        }
        if (value) result |= UINT32_C(1) << bit;
    }
    return result;
}

static void check(unsigned selector, uint32_t current, uint8_t a, uint8_t b)
{
    uint32_t actual = UINT32_C(0xdeadbeef);
    assert(m1_osd_mask_transform(selector, current, a, b, &actual) ==
           M1_OSD_MASK_OK);
    assert(actual == bit_oracle(selector, current, a, b));
}

int main(void)
{
    static const uint32_t high_words[] = {
        UINT32_C(0x80000000), UINT32_C(0xffffffff),
        UINT32_C(0x12345678), UINT32_C(0x00000040),
        UINT32_C(0xffffffc0)
    };
    static const uint8_t high_bytes[] = {0, 0x3f, 0xff};
    unsigned selector, current, a, b;
    unsigned long long exhaustive = 0, high = 0;
    uint32_t unchanged = UINT32_C(0xdeadbeef);

    for (selector = 0; selector < 4; ++selector)
        for (current = 0; current < 64; ++current)
            for (a = 0; a < 64; ++a)
                for (b = 0; b < 64; ++b) {
                    check(selector, current, (uint8_t)a, (uint8_t)b);
                    ++exhaustive;
                }

    for (selector = 0; selector < 4; ++selector)
        for (current = 0; current < sizeof high_words / sizeof high_words[0];
             ++current)
            for (a = 0; a < sizeof high_bytes / sizeof high_bytes[0]; ++a)
                for (b = 0; b < sizeof high_bytes / sizeof high_bytes[0]; ++b) {
                    check(selector, high_words[current],
                          high_bytes[a], high_bytes[b]);
                    ++high;
                }

    assert(m1_osd_mask_transform(4, 0xffffffff, 0xff, 0xff,
                                 &unchanged) == M1_OSD_MASK_INVALID_SELECTOR);
    assert(unchanged == UINT32_C(0xdeadbeef));
    assert(m1_osd_mask_transform(UINT32_MAX, 0, 0, 0,
                                 &unchanged) == M1_OSD_MASK_INVALID_SELECTOR);
    assert(unchanged == UINT32_C(0xdeadbeef));
    assert(m1_osd_mask_transform(0, 0, 0, 0, 0) == M1_OSD_MASK_BAD_OUTPUT);
    printf("{\"status\":\"passed\",\"exhaustive_cases\":%llu,"
           "\"high_word_cases\":%llu,\"negative_cases\":3}\n",
           exhaustive, high);
    return 0;
}
