/* SPDX-License-Identifier: MIT
 * Shared C/assembler constants for the observed 76-byte task frame.
 */
#ifndef M1_CONTEXT_OFFSETS_H
#define M1_CONTEXT_OFFSETS_H
#define M1_FRAME_MODE 0x30
#define M1_FRAME_USER_SP 0x34
#define M1_FRAME_USER_LR 0x38
#define M1_FRAME_SVC_LR 0x3c
#define M1_FRAME_CPSR 0x40
#define M1_FRAME_R12 0x44
#define M1_FRAME_PC 0x48
#define M1_FRAME_SIZE 0x4c
#define M1_SWITCH_SAVED_FRAME 0
#endif
