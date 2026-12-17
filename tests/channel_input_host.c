/* SPDX-License-Identifier: MIT */
#include "m1_channel_input.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct fake_register {
    uint32_t word;
    uint32_t last_address;
    unsigned reads;
    int fail;
} fake_register;

static int fake_read(void *context, uint32_t address, uint32_t *value)
{
    fake_register *reg = context;
    reg->last_address = address;
    ++reg->reads;
    *value = reg->word;
    return reg->fail;
}

static void check_empty(const m1_channel_sample *sample)
{
    assert(sample->register_address == 0);
    assert(sample->raw16 == 0);
    assert(sample->packed == 0);
    assert(sample->level8 == 0);
}

int main(void)
{
    static const struct {
        unsigned channel;
        uint32_t address;
        unsigned high;
    } traced[] = {
        {9, UINT32_C(0x301502d0), 1},
        {3, UINT32_C(0x301502c4), 1},
        {5, UINT32_C(0x301502c8), 1},
        {6, UINT32_C(0x301502cc), 0}
    };
    fake_register reg = {0};
    m1_channel_sample sample;
    unsigned n, raw, i;
    uint32_t invalid_word = UINT32_C(0xffffffff);

    memset(&sample, 0xa5, sizeof(sample));
    assert(m1_channel_read(10, 0, fake_read, &reg, 0) == M1_CHANNEL_BAD_ARGUMENT);
    assert(reg.reads == 0);
    assert(m1_channel_read(10, 0, 0, &reg, &sample) == M1_CHANNEL_BAD_ARGUMENT);
    check_empty(&sample);
    assert(m1_channel_read(0, 3, fake_read, &reg, &sample) == M1_CHANNEL_DISABLED);
    check_empty(&sample);
    assert(m1_channel_read(10, 10, fake_read, &reg, &sample) == M1_CHANNEL_OUT_OF_RANGE);
    check_empty(&sample);
    assert(m1_channel_read(1, 16, fake_read, &reg, &sample) == M1_CHANNEL_OUT_OF_RANGE);
    check_empty(&sample);
    assert(reg.reads == 0);

    /* Exhaust every allowed index, including the less-used 10..15 branch. */
    for (n = 0; n < 16; ++n) {
        unsigned before = reg.reads;
        reg.word = UINT32_C(0x1234abcd);
        assert(m1_channel_read(n < 10 ? 10u : 1u, n,
                               fake_read, &reg, &sample) == M1_CHANNEL_OK);
        assert(reg.reads == before + 1);
        assert(reg.last_address == UINT32_C(0x301502c0) + 4u * (n / 2u));
        assert(sample.register_address == reg.last_address);
        assert(sample.raw16 == (n % 2 ? 0x1234u : 0xabcdu));
    }
    for (i = 0; i < sizeof(traced) / sizeof(traced[0]); ++i) {
        unsigned before = reg.reads;
        reg.word = UINT32_C(0x1234abcd);
        assert(m1_channel_read(10, traced[i].channel, fake_read, &reg,
                               &sample) == M1_CHANNEL_OK);
        assert(reg.reads == before + 1);
        assert(sample.register_address == traced[i].address);
        assert(sample.raw16 == (traced[i].high ? 0x1234u : 0xabcdu));
    }

    /* Use division and remainder as an arithmetic oracle for every raw16. */
    for (raw = 0; raw <= UINT16_MAX; ++raw) {
        reg.word = ((uint32_t)raw << 16) | (UINT32_C(0xffff) - raw);
        assert(m1_channel_read(10, 9, fake_read, &reg, &sample) == M1_CHANNEL_OK);
        assert(sample.raw16 == raw);
        assert(sample.packed == raw / 4u);
        assert(sample.level8 == ((raw / 16u) % 256u));
        assert(m1_channel_read(10, 6, fake_read, &reg, &sample) == M1_CHANNEL_OK);
        assert(sample.raw16 == UINT16_MAX - raw);
        assert(sample.packed == (UINT16_MAX - raw) / 4u);
        assert(sample.level8 == (((UINT16_MAX - raw) / 16u) % 256u));
    }
    reg.word = invalid_word;
    assert(m1_channel_read(10, 9, fake_read, &reg, &sample) == M1_CHANNEL_OK);
    assert(sample.raw16 == UINT16_MAX && sample.packed == 0x3fffu &&
           sample.level8 == 255u);
    reg.fail = -1;
    memset(&sample, 0xa5, sizeof(sample));
    assert(m1_channel_read(10, 9, fake_read, &reg, &sample) == M1_CHANNEL_READ_FAILED);
    check_empty(&sample);
    puts("{\"status\":\"passed\",\"all_raw16\":65536,\"all_channels\":16,\"traced_channels\":4,\"invalid_distinguished\":true}");
    return 0;
}
