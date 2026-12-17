/* SPDX-License-Identifier: MIT */
#ifndef M1_CHANNEL_INPUT_H
#define M1_CHANNEL_INPUT_H
#include <stdint.h>

/* Software contract for the channel-reading path in the saved YI M1 image.
 * This module never touches a physical address itself. The caller supplies a
 * read-only 32-bit register reader and the current mode; no mode register,
 * pinmux, interrupt, or physical button mapping is inferred here.
 */
typedef int (*m1_channel_read32)(void *context, uint32_t address,
                                 uint32_t *value);

enum m1_channel_status {
    M1_CHANNEL_OK = 0,
    M1_CHANNEL_BAD_ARGUMENT = -1,
    M1_CHANNEL_DISABLED = -2,
    M1_CHANNEL_OUT_OF_RANGE = -3,
    M1_CHANNEL_READ_FAILED = -4
};

typedef struct m1_channel_sample {
    uint32_t register_address;
    uint16_t raw16;
    uint16_t packed;
    uint8_t level8;
} m1_channel_sample;

/* mode==0 disables reads; mode==10 permits channels 0..9; every other
 * nonzero mode permits channels 0..15, matching the shown firmware branch.
 * On every failure with a non-NULL output, all output fields are zero and the
 * reader is called only for an accepted channel. A nonzero reader result is
 * failure regardless of any value it may have written.
 *
 * On success, packed=raw16>>2 and level8=(raw16>>4)&0xff. The return status
 * must accompany level8: an invalid firmware read can also narrow to 255.
 */
int m1_channel_read(uint32_t mode, uint32_t channel,
                    m1_channel_read32 reader, void *context,
                    m1_channel_sample *output);
#endif
