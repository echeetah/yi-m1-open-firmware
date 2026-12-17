/* SPDX-License-Identifier: MIT */
#ifndef M1_BUTTON_MAILBOX_H
#define M1_BUTTON_MAILBOX_H

#include <stdint.h>
#include "m1_button_filters.h"

#define M1_BUTTON_MAILBOX_TAG UINT16_C(0x0104)

/* Host-side contract only. The full vendor message and RTOS mailbox ABI are
 * not known; the transport receives the proven tag and four payload bytes.
 */
typedef struct m1_button_mailbox_ops {
    int (*query)(void *context, uint32_t *third_output);
    int (*send)(void *context, uint16_t tag, const uint8_t payload[4]);
    void (*notify)(void *context);
    void *context;
} m1_button_mailbox_ops;

enum m1_button_mailbox_outcome {
    M1_MAILBOX_BAD_ARGUMENT = -17,
    M1_MAILBOX_CORRUPT_FIFO = -50,
    M1_MAILBOX_SKIPPED_MODE = 1,
    M1_MAILBOX_BLOCKED_PENDING = 2,
    M1_MAILBOX_EMPTY = 3,
    M1_MAILBOX_SENT = 4,
    M1_MAILBOX_SEND_FAILED = 5
};

typedef struct m1_button_mailbox_result {
    int outcome;
    int query_status; /* nonzero does not suppress vendor's local send path */
    int send_status;
    uint8_t consumed_fifo;
    uint8_t used_fallback;
    uint8_t payload[4];
} m1_button_mailbox_result;

/* Models only the two proven mode writes in 0x2f70e4. Returns 1 on write,
 * 0 when unchanged, or M1_MAILBOX_BAD_ARGUMENT for a null mode pointer.
 */
int m1_button_mailbox_update_mode(uint8_t *mode, uint8_t byte2, uint8_t byte3);

/* One synchronous sender step. The FIFO pop precedes send, including when
 * send fails. Failure is reported; no retry is invented. The query's third
 * output is read only when query succeeds. notify runs after every attempted
 * send, and mode becomes 0xff if callbacks return. No locking is provided.
 */
m1_button_mailbox_result m1_button_mailbox_step(
    m1_button_fifo *fifo, uint8_t *mode, const m1_button_mailbox_ops *ops);

#endif
