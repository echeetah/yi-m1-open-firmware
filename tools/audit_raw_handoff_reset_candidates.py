#!/usr/bin/env python3
"""Read-only anchors for candidate raw-state resets, without reachability claims."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xd8ed4: ('ldrh', 'r1, [sp, #0x1a]'),
    0xd8ed8: ('ldr', 'r0, [pc, #0x64c]'),
    0xd8edc: ('subs', 'r2, r1, r0'),
    0xd8ee4: ('subs', 'r2, r2, #4'),
    0xd8ee8: ('subs', 'r2, r2, #1'),
    0xd8ef4: ('ldr', 'r0, [pc, #0x664]'),
    0xd8ef8: ('subs', 'r2, r2, r0'),
    0xd8efc: ('subs', 'r2, r2, #1'),
    0xd8f04: ('subs', 'r2, r2, #6'),
    0xd8f0c: ('ldr', 'r0, [pc, #0x61c]'),
    0xd8f10: ('subs', 'r2, r2, r0'),
    0xd8f18: ('subs', 'r2, r2, #4'),
    0xd8f1c: ('subsne', 'r2, r2, #2'),
    0xd8f24: ('subs', 'r2, r2, #3'),
    0xd8f2c: ('subs', 'r2, r2, #0xfc'),
    0xd8f30: ('subs', 'r2, r2, #1'),
    0xd8f38: ('subs', 'r2, r2, #0x2c'),
    0xd8f40: ('subs', 'r2, r2, #0x13'),
    0xd8f4c: ('subs', 'r2, r2, #2'),
    0xd8f58: ('subs', 'r2, r2, #2'),
    0xd8f64: ('subs', 'r2, r2, #1'),
    0xd8f6c: ('subs', 'r2, r2, #0x28'),
    0xd8f74: ('subs', 'r2, r2, #0x13'),
    0xd8f78: ('subs', 'r2, r2, #1'),
    0xd8f8c: ('add', 'r0, sp, #0x44'),
    0xd8f90: ('bl', '#0x3d068'),
    0xd8f94: ('mov', 'r1, #0xfd'),
    0xd8f98: ('strb', 'r1, [sp, #0x44]'),
    0xd8f9c: ('add', 'r0, sp, #0x44'),
    0xd8fa0: ('bl', '#0x3d084'),
    0xd8f80: ('ldr', 'r0, [pc, #0x5dc]'),
    0xd8f84: ('cmp', 'r2, r0'),
    0xd8f88: ('bne', '#0xd9324'),
    0x3d084: ('push', '{r4, r5, lr}'),
    0x3d088: ('mov', 'r4, r0'),
    0x3d098: ('ldrb', 'r1, [r4]'),
    0x3d09c: ('ldr', 'r0, [pc, #0x94]'),
    0x3d0a0: ('cmp', 'r1, #0xfd'),
    0x3d0a4: ('ldrbeq', 'r1, [r0]'),
    0x3d0a8: ('subeq', 'r1, r1, #1'),
    0x3d0ac: ('strbeq', 'r1, [r0]'),
    0x3d0b0: ('strbeq', 'r1, [r4]'),
    0x3d0dc: ('cmp', 'r1, #0'),
    0x3d0e0: ('strbeq', 'r1, [r0]'),
    0x3a6e8: ('ldr', 'r3, [pc, #0x778]'),
    0x3a6f0: ('ldr', 'r0, [r3]'),
    0x3a6f4: ('ldrb', 'r2, [r1, r0]'),
    0x3a6f8: ('tst', 'r2, #1'),
    0x3a6fc: ('popeq', '{r0, r1, r4, r5, r6, pc}'),
    0x3a704: ('ldr', 'r3, [pc, #0x75c]'),
    0x3a708: ('add', 'r0, r0, #1'),
    0x3a70c: ('str', 'r0, [r3]'),
    0x3a710: ('ldr', 'r3, [r5, #0x18]'),
    0x3a714: ('cmp', 'r0, r3'),
    0x3a71c: ('moveq', 'r0, #0'),
    0x3a720: ('streq', 'r0, [r3]'),
    0x3a998: ('bl', '#0x3a670'),
    0x3a9b8: ('bl', '#0x3a670'),
    0xc6940: ('cmn', 'r4, #8'),
    0xc6944: ('popne', '{r0, r4, r5, r6, r7, pc}'),
    0xc6948: ('mov', 'r0, #0'),
    0xc694c: ('ldr', 'r1, [pc, #-0x18c]'),
    0xc6954: ('str', 'r0, [r1]'),
    0xc6958: ('bl', '#0x3a3c8'),
    0x3a3cc: ('str', 'r0, [r1]'),
    0xc695c: ('ldr', 'r1, [pc, #-0x18c]'),
    0xc6960: ('strb', 'r0, [r1]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (pc, row, expected)
        rows.append(row)
    literals = {}
    for pc, value in {0xd8ed8: 0xc00a, 0xd8ef4: 0x3f2,
                      0xd8f0c: 0x5f8, 0xd8f80: 0x337b,
                      0x3d09c: 0xc14c7b20, 0x3a6e8: 0xc140e97c,
                      0x3a704: 0xc140e97c, 0xc694c: 0xc140e980,
                      0xc695c: 0xc14c7b20}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    calls = image.branch_candidates({0x3d084, 0x3a670, 0x3a3c8})
    assert len(calls['0x0003d084']) == 48
    assert any(x['vma'] == '0x000d8fa0' for x in calls['0x0003d084'])
    assert {x['vma'] for x in calls['0x0003a670']} == {'0x0003a998', '0x0003a9b8'}
    assert any(x['vma'] == '0x000c6958' for x in calls['0x0003a3c8'])
    subtractions = [4, 1, 0x3f2, 1, 6, 0x5f8, 4, 2, 3,
                    0xfc, 1, 0x2c, 0x13, 2, 2, 1, 0x28, 0x13, 1]
    assert 0xc00a + sum(subtractions) + 0x337b == 0xff01
    remainder = 0xff01 - 0xc00a
    intermediates = [remainder]
    for amount in subtractions:
        remainder -= amount
        intermediates.append(remainder)
    assert remainder == 0x337b and all(x > 0 for x in intermediates)
    result = {
        'scope': 'Local reset candidates and direct A32 caller census only',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals,
        'dispatcher_case': {'input_halfword': '0xff01',
                            'subtractions': subtractions,
                            'positive_intermediates': intermediates,
                            'normalized_r2_at_0xd8f84': '0x337b'},
        'direct_branch_candidates': calls,
        'conditional_transitions': [
            '0xd8f8c-0xd8fa0 constructs stack byte 0xfd and calls 0x3d084 under its earlier dispatcher guard; then, if old c14c7b20=2, 0x3d0a0-0x3d0ac stores 1 there and to [r4].',
            '0x3a6e8-0x3a720: if c140e97c=1, selected flag bit is 1, and [r5+0x18]=2, store 0 to c140e97c.',
            '0xc6940-0xc6960: if r4=-8, reset c140e980, c140e97c, and c14c7b20 to 0 together.'
        ],
        'limitations': [
            'One of 48 syntax-only direct call candidates constructs 0xfd, but its dispatcher guard and ordering after the index2 writer are not established.',
            'Both direct calls of 0x3a670 are before the second post-increment selector in the identified case branch.',
            'The common reset also clears the index and c140e980; no connected ordering with subsequent reinitialization is shown.',
            'No proof that the table byte c140e8e6 persists, or that any route reaches GUI dialog 0x1d00.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; conditional reset candidates, no joined route')


if __name__ == '__main__':
    main()
