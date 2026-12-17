/* SPDX-License-Identifier: MIT */
#include "m1_channel_input.h"

#define M1_CHANNEL_REGISTER_BASE UINT32_C(0x301502c0)

static void clear_sample(m1_channel_sample *output)
{
    output->register_address = 0;
    output->raw16 = 0;
    output->packed = 0;
    output->level8 = 0;
}

int m1_channel_read(uint32_t mode, uint32_t channel,
                    m1_channel_read32 reader, void *context,
                    m1_channel_sample *output)
{
    uint32_t address, word;
    uint16_t raw;

    if (!output) return M1_CHANNEL_BAD_ARGUMENT;
    clear_sample(output);
    if (!reader) return M1_CHANNEL_BAD_ARGUMENT;
    if (mode == 0) return M1_CHANNEL_DISABLED;
    if (channel > (mode == 10 ? 9u : 15u)) return M1_CHANNEL_OUT_OF_RANGE;

    address = M1_CHANNEL_REGISTER_BASE + 4u * (channel / 2u);
    word = 0;
    if (reader(context, address, &word) != 0) {
        /* The caller may legitimately use output as the reader context. */
        clear_sample(output);
        return M1_CHANNEL_READ_FAILED;
    }
    raw = (uint16_t)(channel & 1u ? word >> 16 : word);
    output->register_address = address;
    output->raw16 = raw;
    output->packed = (uint16_t)(raw >> 2);
    output->level8 = (uint8_t)((raw >> 4) & 0xffu);
    return M1_CHANNEL_OK;
}
