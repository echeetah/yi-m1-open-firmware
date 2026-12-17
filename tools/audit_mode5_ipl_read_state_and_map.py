#!/usr/bin/env python3
"""Trace IPL init sentinels and the first page-map entry into command 0x20."""

import json
from pathlib import Path
import sys

import capstone

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, offset, sha, window


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    arm, thumb = capstone.CS_MODE_ARM, capstone.CS_MODE_THUMB
    groups = {
        'initial_sentinels': window(blob, 0x2300a14e, 0x2300a17e, thumb),
        'map_source_entry': window(blob, 0x23009f0a, 0x23009f2c, thumb),
        'map_validation_and_copy': window(blob, 0x23009ffe, 0x2300a08c, thumb),
        'copy_direction': window(blob, 0x23000d88, 0x23000dac, arm),
        'command_predispatch': window(blob, 0x23008b4a, 0x23008b86, thumb),
        'read_state_setup': window(blob, 0x23007bd4, 0x23007c30, thumb),
    }
    init = groups['initial_sentinels']
    source = groups['map_source_entry']
    mapping = groups['map_validation_and_copy']
    copy = groups['copy_direction']
    pre = groups['command_predispatch']
    read = groups['read_state_setup']
    check(init, 0x2300a14e, 'movs', 'r4, #0')
    assert check(init, 0x2300a154, 'ldr', 'r1, [pc, #0x230]')['literal']['value'] == '0x2300ef00'
    assert check(init, 0x2300a152, 'ldr', 'r2, [pc, #0x230]')['literal']['value'] == '0x0000ffff'
    check(init, 0x2300a158, 'strh', 'r2, [r0, r1]')
    check(init, 0x2300a15a, 'adds', 'r4, #1')
    assert check(init, 0x2300a160, 'ldr', 'r0, [pc, #0x228]')['literal']['value'] == '0x000003e8'
    check(init, 0x2300a164, 'blo', '#0x2300a152')
    assert check(init, 0x2300a166, 'ldr', 'r0, [pc, #0x228]')['literal']['value'] == '0x2300e5b8'
    check(init, 0x2300a16c, 'str', 'r1, [r0]')
    assert check(init, 0x2300a16e, 'ldr', 'r0, [pc, #0x224]')['literal']['value'] == '0x2300e5b4'
    check(init, 0x2300a174, 'str', 'r1, [r0]')
    assert check(source, 0x23009f10, 'ldr', 'r6, [pc, #0x1d0]')['literal']['value'] == '0x2300e5e0'
    check(mapping, 0x2300a000, 'ldr', 'r1, [pc, #0x100]')
    check(mapping, 0x2300a002, 'cmp', 'r0, r1')
    check(mapping, 0x2300a004, 'bne', '#0x2300a02c')
    check(mapping, 0x2300a02c, 'movs', 'r0, #0')
    check(mapping, 0x2300a02e, 'mvns', 'r0, r0')
    check(mapping, 0x2300a030, 'b', '#0x2300a08a')
    assert check(mapping, 0x2300a064, 'ldr', 'r3, [pc, #0xb0]')['literal']['value'] == '0x2300eefa'
    check(mapping, 0x2300a066, 'ldrh', 'r0, [r3]')
    check(mapping, 0x2300a068, 'lsls', 'r2, r0, #1')
    assert check(mapping, 0x2300a06c, 'ldr', 'r0, [pc, #0x5c]')['literal']['value'] == '0x2300ef00'
    check(mapping, 0x2300a06e, 'adds', 'r1, #0xc')
    check(mapping, 0x2300a070, 'blx', '#0x23000d88')
    check(mapping, 0x2300a088, 'movs', 'r0, #0')
    check(copy, 0x23000da4, 'ldrb', 'r3, [r1], #1')
    check(copy, 0x23000da8, 'strb', 'r3, [r0], #1')
    assert check(pre, 0x23008b4a, 'ldr', 'r2, [pc, #0x15c]')['literal']['value'] == '0x2300e5b8'
    check(pre, 0x23008b4c, 'ldr', 'r0, [r2]')
    check(pre, 0x23008b54, 'beq', '#0x23008b64')
    check(pre, 0x23008b5e, 'bl', '#0x23008676')
    check(pre, 0x23008b66, 'cmp', 'r0, #0x20')
    assert check(read, 0x23007bec, 'ldr', 'r0, [r6]')['vma'] == '0x23007bec'
    check(read, 0x23007bf4, 'bne', '#0x23007c30')
    check(read, 0x23007bf6, 'movs', 'r0, #0')
    check(read, 0x23007c18, 'str', 'r0, [r6]')
    prior = out.parent/'mode5-ipl-read-entry-cutset-264-v3.json'
    result = {
        'scope': 'conditional coherent init of ef00/e5b8/e5b4 and direct command-0x20 route; no hardware outcome proof',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'windows': groups,
        'derived': {
            'init_map': '1000 halfwords at 0x2300ef00 filled with 0xffff before 9f0a',
            'init_state_words': {'0x2300e5b8': '0xffffffff', '0x2300e5b4': '0xffffffff'},
            'map_copy_on_success': '0x2300ef00 <- 0x2300e5e0+0xc, byte length 2*u16[0x2300eefa]',
            'first_entry_if_length_positive': 'u16[0x2300ef00] <- u16[0x2300e5ec]',
            'command20_precondition_if_sentinels_preserved': 'e5b8=-1 skips direct 8b32 predispatch at 8b54',
            'read_state_if_sentinel_preserved': 'e5b4=-1 selects 7bf6 initial descriptor reset then sets e5b4=0 at 7c18',
        },
        'limits': [
            '9f0a must pass its validation and copy and return 0; its source buffer content is runtime data.',
            'No complete alias/IRQ proof preserves e5b8/e5b4 between init and the read dispatcher.',
            'The first map entry can remain 0xffff if copied source contains that value; PIO reachability and physical NAND data are unmeasured.',
            'No transfer to 0x5ffe0000, persistence, or backend5 path follows.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
