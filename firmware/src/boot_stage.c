/* SPDX-License-Identifier: MIT
 * Order reconstructed from reset control flow. TCM/MPU have source backends;
 * the real kernel entry remains undefined in the release object.
 */
#include "m1_boot.h"

void m1_stage2(void)
{
    m1_tcm_prepare();
    m1_mpu_prepare();
    m1_boot_prepare_memory();
}
