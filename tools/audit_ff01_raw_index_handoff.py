#!/usr/bin/env python3
"""Read-only A32 proof of a conditional 0xff01 -> 0xfd -> index decrement route."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x8c8e0: ('bl', '#0x1b6ec'),
    0x8c8e4: ('ldreq', 'r7, [pc, #0x504]'),
    0x8ca90: ('bl', '#0x3b650'),
    0x8ca94: ('cmp', 'r0, #1'),
    0x8ca98: ('bne', '#0x8cae4'),
    0x8ca9c: ('ldr', 'sl, [r7, #0x40]'),
    0x8caa0: ('cmp', 'sl, #0'),
    0x8caa4: ('beq', '#0x8cae4'),
    0x8caa8: ('ldrsb', 'r0, [r7, #0x38]'),
    0x8caac: ('cmp', 'r0, #1'),
    0x8cab0: ('bne', '#0x8cadc'),
    0x8cad4: ('ldreq', 'r0, [pc, #0x3a4]'),
    0x8cad8: ('beq', '#0x8cae0'),
    0x8cadc: ('ldr', 'r0, [pc, #0x3a0]'),
    0x8cae0: ('blx', 'sl'),
    0xdac74: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0xdac80: ('strh', 'r0, [sp, #0x1a]'),
    0xdac84: ('ldr', 'r1, [r5, #0x7c]'),
    0xdac8c: ('cmp', 'r1, #0xe7'),
    0xdac90: ('beq', '#0xdae1c'),
    0xdac94: ('ldr', 'r0, [pc, #-0xb38]'),
    0xdac98: ('mov', 'r1, #2'),
    0xdac9c: ('str', 'r1, [r0]'),
    0xdacb8: ('ldr', 'r6, [pc, #0x64]'),
    0xdad00: ('mov', 'r1, #0xe7'),
    0xdad04: ('str', 'r1, [r5, #0x7c]'),
    0xdad08: ('ldr', 'r1, [pc, #0x50]'),
    0xdad0c: ('strb', 'r7, [r6, #0x38]'),
    0xdad10: ('str', 'r1, [r6, #0x40]'),
    0xdae48: ('ldrh', 'r0, [sp, #0x1a]'),
    0xdae50: ('subs', 'r1, r0, r2'),
    0xdae5c: ('subs', 'r1, r1, r2'),
    0xdae64: ('subs', 'r1, r1, #4'),
    0xdae68: ('subsne', 'r1, r1, #2'),
    0xdae70: ('bl', '#0x126600'),
    0xdae7c: ('subs', 'r1, r1, r2'),
    0xdae84: ('cmp', 'r1, #1'),
    0xdae8c: ('bl', '#0xd8dd0'),
    0x126600: ('subs', 'r1, r1, #3'),
    0x126604: ('subs', 'r1, r1, #1'),
    0xd8dd8: ('strh', 'r0, [sp, #0x1a]'),
    0xd8dec: ('cmp', 'r1, #0xe7'),
    0xd8df0: ('beq', '#0xd8eb0'),
    0xd8e2c: ('str', 'r1, [r4]'),
    0xd8ed4: ('ldrh', 'r1, [sp, #0x1a]'),
    0xd8f80: ('ldr', 'r0, [pc, #0x5dc]'),
    0xd8f84: ('cmp', 'r2, r0'),
    0xd8f88: ('bne', '#0xd9324'),
    0xd8f94: ('mov', 'r1, #0xfd'),
    0xd8f98: ('strb', 'r1, [sp, #0x44]'),
    0xd8f9c: ('add', 'r0, sp, #0x44'),
    0xd8fa0: ('bl', '#0x3d084'),
    0x3d098: ('ldrb', 'r1, [r4]'),
    0x3d09c: ('ldr', 'r0, [pc, #0x94]'),
    0x3d0a0: ('cmp', 'r1, #0xfd'),
    0x3d0a4: ('ldrbeq', 'r1, [r0]'),
    0x3d0a8: ('subeq', 'r1, r1, #1'),
    0x3d0ac: ('strbeq', 'r1, [r0]'),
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
    for pc, value in {0x8c8e4: 0xc140e8b4, 0x8cad4: 0xff06,
                      0x8cadc: 0xff01, 0xdac94: 0xc140e97c,
                      0xdacb8: 0xc140e8b4, 0xdad08: 0xdac74,
                      0xd8f80: 0x337b, 0x3d09c: 0xc14c7b20}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    assert 0xc140e8b4 + 0x40 == 0xc140e8f4
    r = 0xff01
    steps = [0xc00f, 0x9f1, 4, 2, 3, 1, 0x13f]
    values = [r]
    for amount in steps:
        r -= amount
        values.append(r)
    assert values == [0xff01, 0x3ef2, 0x3501, 0x34fd, 0x34fb,
                      0x34f8, 0x34f7, 0x33b8]
    result = {
        'scope': 'Conditional callback route; no observed firmware execution or raw-to-GUI join',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals,
        'inner_dispatch_subtractions': steps,
        'inner_dispatch_values_for_ff01': values,
        'conditional_route': [
            '0x8c8e4 selects r7=c140e8b4 only on EQ; 0x8ca9c loads callback from c140e8f4.',
            '0xdad10 conditionally initializes c140e8f4=dac74 and 0xdad04 mode word e7.',
            '0x8cadc loads ff01; 0x8cae0 calls callback under further guards.',
            '0xdac74 with mode e7 preserves halfword in its stack and 0xdae8c can call d8dd0 with r0=ff01.',
            '0xd8dd0 with mode e7 dispatches ff01 to 0xd8f94, creating byte fd for 0x3d084.',
            '0x3d0ac decreases c14c7b20 from 2 to 1, conditional on the old byte being 2 and no intervening change.'
        ],
        'limitations': [
            'Initialization of the callback occurs in a separate invocation and may itself alter c140e97c.',
            'Numerous guards and nested calls between producer and decrement remain unmeasured and could change RAM.',
            'The producer is not tied to a physical button or GUI event, and the later raw witness is not joined.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; conditional ff01-to-index decrement route')


if __name__ == '__main__':
    main()
