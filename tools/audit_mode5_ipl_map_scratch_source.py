#!/usr/bin/env python3
"""Bound the first 9f0a scratch-to-map copy to one conditional IPL path."""

import json
from pathlib import Path
import sys

import capstone

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, sha, u32, window


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    thumb, arm = capstone.CS_MODE_THUMB, capstone.CS_MODE_ARM
    groups = {
        'scratch_pointer_store': window(blob, 0x23006b4e, 0x23006b5a, thumb),
        'memory_classifier': window(blob, 0x23004ec0, 0x23004ede, thumb),
        'pio_copy': window(blob, 0x23005316, 0x230053f4, thumb),
        'controller_to_scratch': window(blob, 0x23005618, 0x23005818, thumb),
        'entry_and_first_iteration': window(blob, 0x23009f0a, 0x23009f44, thumb),
        'controller_buffer_and_checks': window(blob, 0x23009f6e, 0x23009faa, thumb),
        'chunk_length_and_copy': window(blob, 0x23009faa, 0x23009ffe, thumb),
        'map_validation_and_copy': window(blob, 0x23009ffe, 0x2300a074, thumb),
        'copier_direction': window(blob, 0x23000d88, 0x23000dac, arm),
    }
    p, classifier, pio, controller, e, c, k, m, d = (groups[n] for n in groups)
    assert u32(blob, 0x2300d308) == 0x2300dd20
    assert check(p, 0x23006b52, 'ldr', 'r1, [pc, #0x1ec]')['literal']['value'] == '0x2300dd20'
    assert check(p, 0x23006b54, 'ldr', 'r2, [pc, #0x1dc]')['literal']['value'] == '0x2300d304'
    check(p, 0x23006b56, 'str', 'r1, [r2, #4]')
    check(classifier, 0x23004ec8, 'cmp', 'r2, r1')
    check(classifier, 0x23004ed0, 'cmp', 'r2, r1')
    check(classifier, 0x23004ed8, 'movs', 'r1, #0')
    assert check(controller, 0x23005622, 'ldr', 'r4, [pc, #0x258]')['literal']['value'] == '0x21801002'
    check(controller, 0x23005748, 'adds', 'r0, r6, #0')
    check(controller, 0x2300574a, 'bl', '#0x23005316')
    check(controller, 0x23005750, 'beq', '#0x23005758')
    check(controller, 0x23005752, 'movs', 'r2, #1')
    check(controller, 0x23005754, 'orrs', 'r5, r2')
    assert check(controller, 0x23005780, 'ldr', 'r2, [pc, #0xfc]')['literal']['value'] == '0x00000208'
    check(controller, 0x23005782, 'adds', 'r0, r6, r2')
    check(controller, 0x23005784, 'bl', '#0x23005316')
    check(controller, 0x230057c0, 'bl', '#0x23005316')
    check(controller, 0x230057f6, 'bl', '#0x23005316')
    assert check(pio, 0x2300531a, 'ldr', 'r4, [pc, #0x24c]')['literal']['value'] == '0x2180101c'
    check(pio, 0x2300531e, 'bl', '#0x23004ec0')
    check(pio, 0x23005324, 'beq', '#0x23005334')
    check(pio, 0x23005334, 'adds', 'r1, r5, #0')
    check(pio, 0x2300533c, 'ldrh', 'r6, [r4]')
    check(pio, 0x23005340, 'strh', 'r6, [r3]')
    check(pio, 0x230053e0, 'cmp', 'r2, #0xd')
    check(pio, 0x230053e2, 'blo', '#0x2300533a')
    assert sum(x['mnemonic'] == 'ldrh' and x['operands'] == 'r6, [r4]' for x in pio) == 20
    assert sum(x['mnemonic'] == 'strh' and x['operands'] == 'r6, [r3]' for x in pio) == 20
    assert check(e, 0x23009f0e, 'ldr', 'r5, [pc, #0x1d0]')['literal']['value'] == '0x2300d308'
    assert check(e, 0x23009f10, 'ldr', 'r6, [pc, #0x1d0]')['literal']['value'] == '0x2300e5e0'
    check(e, 0x23009f12, 'bl', '#0x23009a20')
    check(e, 0x23009f22, 'bne', '#0x23009f2a')
    check(e, 0x23009f2a, 'movs', 'r4, #0')
    check(e, 0x23009f2c, 'b', '#0x23009ff6')
    check(c, 0x23009f6e, 'ldr', 'r1, [r5]')
    check(c, 0x23009f70, 'adds', 'r0, r1, #0')
    check(c, 0x23009f72, 'bl', '#0x23005618')
    for address, operands, expected in ((0x23009f84, 'r1, [pc, #0x16c]', '0x00000202'),
                                        (0x23009f8e, 'r1, [pc, #0x168]', '0x00000203'),
                                        (0x23009f98, 'r1, [pc, #0x160]', '0x00000200')):
        assert check(c, address, 'ldr', operands)['literal']['value'] == expected
    check(c, 0x23009f9c, 'cmp', 'r0, #0x59')
    check(c, 0x23009f9e, 'beq', '#0x23009fa6')
    check(c, 0x23009fa6, 'movs', 'r7, #0')
    check(k, 0x23009faa, 'lsls', 'r0, r4, #9')
    assert check(k, 0x23009fac, 'ldr', 'r2, [pc, #0x14c]')['literal']['value'] == '0x00000200'
    assert check(k, 0x23009fb0, 'ldr', 'r1, [pc, #0x14c]')['literal']['value'] == '0x00000860'
    check(k, 0x23009fb4, 'bgt', '#0x23009fbc')
    assert check(k, 0x23009fb6, 'ldr', 'r1, [pc, #0x144]')['literal']['value'] == '0x00000200'
    check(k, 0x23009fb8, 'str', 'r1, [sp]')
    assert check(k, 0x23009fd0, 'ldr', 'r0, [pc, #0x128]')['literal']['value'] == '0x00000200'
    check(k, 0x23009fd2, 'adds', 'r0, #8')
    check(k, 0x23009fd6, 'muls', 'r1, r7, r1')
    check(k, 0x23009fd8, 'ldr', 'r0, [r5]')
    check(k, 0x23009fda, 'ldr', 'r2, [sp]')
    check(k, 0x23009fdc, 'adds', 'r1, r0, r1')
    check(k, 0x23009fde, 'lsls', 'r0, r4, #9')
    check(k, 0x23009fe0, 'adds', 'r0, r6, r0')
    check(k, 0x23009fe2, 'blx', '#0x23000d88')
    check(k, 0x23009fe6, 'adds', 'r4, #1')
    check(k, 0x23009fec, 'adds', 'r7, #1')
    check(k, 0x23009ff2, 'cmp', 'r7, #4')
    check(k, 0x23009ff4, 'blo', '#0x23009faa')
    assert check(m, 0x2300a000, 'ldr', 'r1, [pc, #0x100]')['literal']['value'] == '0x20130801'
    assert check(m, 0x2300a00a, 'ldr', 'r1, [pc, #0x100]')['literal']['value'] == '0xfedc3210'
    assert check(m, 0x2300a064, 'ldr', 'r3, [pc, #0xb0]')['literal']['value'] == '0x2300eefa'
    check(m, 0x2300a066, 'ldrh', 'r0, [r3]')
    check(m, 0x2300a068, 'lsls', 'r2, r0, #1')
    check(m, 0x2300a06a, 'adds', 'r1, r6, #0')
    assert check(m, 0x2300a06c, 'ldr', 'r0, [pc, #0x5c]')['literal']['value'] == '0x2300ef00'
    check(m, 0x2300a06e, 'adds', 'r1, #0xc')
    check(m, 0x2300a070, 'blx', '#0x23000d88')
    check(d, 0x23000da4, 'ldrb', 'r3, [r1], #1')
    check(d, 0x23000da8, 'strb', 'r3, [r0], #1')
    prior = out.parent / 'mode5-ipl-read-state-map-265-v3.json'
    result = {
        'scope': 'first 9f0a scratch-to-staging-to-ef00 path, conditional on stable pointer, valid controller read and successful validation; no physical-source proof',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'saved_pointer': 'u32[0x2300d308]=0x2300dd20',
        'windows': groups,
        'derived_conditional': {
            'controller_first_chunk': '5618(r0=0x2300dd20) -> 5316; 4ec0 classifies that RAM pointer as 0; 5316 PIO branch copies 13*20 halfwords = 520 bytes from 0x2180101c to scratch base',
            'first_copy': '9f0a: r4=r7=0 -> copy 0x200 bytes from *[0x2300d308]+0x208*0 to 0x2300e5e0+0x200*0',
            'first_map_entry_if_pointer_stable_and_eefa_positive': 'u16[0x2300ef00] <- u16[0x2300e5ec] <- u16[0x2300dd2c] <- controller FIFO read 0x2180101c (7th halfword of first 520-byte PIO chunk)',
            'first_copy_length_arithmetic': '0x200*(r4=0)+0x200 <= 0x860 selects 0x200',
        },
        'limits': [
            '0x23005618 must pass MMIO status waits and checks and return success; the physical NAND page and data value behind the controller FIFO are not resolved here.',
            'The saved d308 pointer is not proof of its runtime value after intervening calls or asynchronous writes.',
            'The first staging chunk must remain intact through subsequent chunks and map validation; unproved alias/callee effects remain.',
            'Map entry bytes, ef00[0]!=0xffff, NAND data, 0x5ffe0000 shadow, power-cycle persistence, and backend 5 are not established.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
