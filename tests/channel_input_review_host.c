/* SPDX-License-Identifier: MIT */
/* Adversarial callback review: context may legally alias the output object. */
#include "m1_channel_input.h"
#include <stdint.h>
#include <stdio.h>

static unsigned calls;

static int fails_after_mutating_output(void *context, uint32_t address,
                                       uint32_t *value)
{
    m1_channel_sample *output = context;
    ++calls;
    output->register_address = address;
    output->raw16 = UINT16_MAX;
    output->packed = UINT16_MAX;
    output->level8 = UINT8_MAX;
    *value = UINT32_MAX;
    return -7;
}

int main(void)
{
    m1_channel_sample output = {0};
    int status = m1_channel_read(10, 9, fails_after_mutating_output,
                                 &output, &output);
    int cleared = output.register_address == 0 && output.raw16 == 0 &&
                  output.packed == 0 && output.level8 == 0;
    printf("{\"status\":%d,\"reader_calls\":%u,"
           "\"failure_output_cleared\":%s}\n",
           status, calls, cleared ? "true" : "false");
    return 0;
}
