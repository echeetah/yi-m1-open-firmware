#!/usr/bin/env python3
"""Bounded A32 proof of selector-8 callback's first effect gate."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3f2b8: ('push', '{r4, r5, r6, lr}'),
    0x3f2bc: ('ldr', 'r6, [pc, #0x57c]'),
    0x3f2c0: ('bl', '#0x163300'),
    0x163300: ('mov', 'r5, r0'),
    0x163304: ('ldr', 'r0, [r6]'),
    0x3f2c4: ('ldr', 'r1, [pc, #0x5c0]'),
    0x3f2c8: ('cmp', 'r0, r1'),
    0x3f2cc: ('ldreq', 'r1, [pc, #-0x834]'),
    0x3f2d0: ('ldrbeq', 'r0, [r1]'),
    0x3f2d4: ('mov', 'r4, #0'),
    0x3f2d8: ('cmpeq', 'r0, #2'),
    0x3f2dc: ('bne', '#0x3f344'),
    0x3f2e0: ('mov', 'r0, #3'),
    0x3f2e4: ('bl', '#0x1a7e8'),
    0x3f2e8: ('cmp', 'r0, #1'),
    0x3f2ec: ('bne', '#0x3f344'),
    0x3f2f0: ('ldr', 'r0, [pc, #-0x84c]'),
    0x3f2f4: ('cmp', 'r5, #1'),
    0x3f2f8: ('bne', '#0x3f30c'),
    0x3f30c: ('cmp', 'r5, #2'),
    0x3f310: ('bl', '#0x409d8'),
    0x409d8: ('ldreq', 'r1, [r0]'),
    0x409dc: ('cmpeq', 'r1, #1'),
    0x3f314: ('bne', '#0x3f340'),
    0x3f318: ('bl', '#0x395a54'),
    0x395a54: ('mov', 'r1, #0'),
    0x395a58: ('str', 'r1, [r0]'),
    0x3f31c: ('mov', 'r0, #7'),
    0x3f320: ('bl', '#0x39e1c'),
    0x3f324: ('mov', 'r1, r0'),
    0x3f328: ('ldr', 'r0, [r6]'),
    0x3f32c: ('cmp', 'r1, #1'),
    0x3f330: ('bne', '#0x3f33c'),
    0x3f334: ('bl', '#0xc5e58'),
    0x3f33c: ('bl', '#0xd0474'),
    0x3f340: ('mov', 'r4, #1'),
    0x3f344: ('b', '#0x11b98'),
    0x11b98: ('mov', 'r0, r4'),
    0x11b9c: ('pop', '{r4, r5, r6, pc}'),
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
    for pc, value in {0x3f2bc: 0xc140e980, 0x3f2c4: 0xc09b25a8,
                      0x3f2cc: 0xc14c7b20, 0x3f2f0: 0xc140e97c}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    result = {
        'scope': 'Selector 8 / argument 2 at saved table; first guards and direct local effects only',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals,
        'path_facts': [
            '0x163300 moves callback argument 2 to r5 and loads [c140e980] to r0.',
            'If pointer mismatch, byte !=2, or 0x1a7e8(3) !=1, r4 remains 0 and return is 0.',
            'For r5=2, 0x409d8 compares [c140e97c] with 1.',
            'If [c140e97c] !=1, branch 0x3f314 reaches r4=1 and returns 1 without 0x395a54/0x39e1c.',
            'If [c140e97c] ==1, 0x395a54 writes 0 there; then 0x39e1c(7) and one of 0xc5e58/0xd0474 are called, subject to normal returns.',
        ],
        'limitations': [
            'This does not classify side effects of 0x1a7e8, 0x39e1c, 0xc5e58 or 0xd0474.',
            'Runtime pointer/byte/word values, asynchronous writes, and caller reachability remain unknown.',
            'No physical button to GUI-event producer bridge is shown.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(rows)} A32 anchors; effect gate [c140e97c]==1')


if __name__ == '__main__':
    main()
