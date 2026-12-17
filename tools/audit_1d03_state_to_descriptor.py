#!/usr/bin/env python3
"""Read-only conditional bridge from 0x1d03 state word to GUI descriptor setter."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x129178: ('strne', 'r0, [fp]'),
    0x12ed04: ('ldr', 'sl, [pc, #0x580]'),
    0x12f194: ('bl', '#0x1336e8'),
    0x12f198: ('bne', '#0x12f4f8'),
    0x12f19c: ('ldr', 'r1, [sl]'),
    0x12f1cc: ('ldr', 'r2, [pc, #0x104]'),
    0x12f1d0: ('cmp', 'r1, r2'),
    0x12f1d8: ('bl', '#0x148c90'),
    0x12f1f4: ('ldr', 'r1, [sl]'),
    0x12f1f8: ('cmn', 'r1, #1'),
    0x12f200: ('subs', 'r1, r1, #0x1a00'),
    0x12f204: ('subsne', 'r1, r1, #0x400'),
    0x12f208: ('beq', '#0x12f22c'),
    0x12f20c: ('subs', 'r1, r1, #0x200'),
    0x12f210: ('beq', '#0x12f254'),
    0x12f214: ('cmp', 'r1, #0x300'),
    0x12f218: ('beq', '#0x12f248'),
    0x12f21c: ('bl', '#0x1497ec'),
    0x12f220: ('ldr', 'r1, [sl]'),
    0x12f224: ('bl', '#0x1492fc'),
    0x1497ec: ('ldr', 'r0, [pc, #0x5bc]'),
    0x149300: ('bl', '#0x30d8ac'),
    0x149304: ('mov', 'r6, r0'),
    0x149308: ('bl', '#0xf6c50'),
    0xf6c54: ('mov', 'r5, r1'),
    0x149364: ('ldr', 'r2, [pc, #0xa3c]'),
    0x149368: ('ldr', 'r1, [r2, r0, lsl #2]'),
    0x149374: ('ldr', 'r2, [r1]'),
    0x149378: ('cmp', 'r5, r2'),
    0x14937c: ('moveq', 'r7, r1'),
    0x14938c: ('cmp', 'r7, #0'),
    0x149394: ('beq', '#0x1494d4'),
    0x149424: ('ldr', 'r0, [r7]'),
    0x149428: ('str', 'r7, [r6, #0x184]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    for pc, value in ((0x12ed04, 0xc151475c), (0x12f1cc, 0x1d03),
                      (0x1497ec, 0xc09bbf58), (0x149364, 0x61bb10)):
        assert image.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert image.u32(0x61bba8) == 0xc09bb6ac
    assert image.u32(0xc09bb6ac) == 0x1d03
    assert image.u32(0xc09bb6ac + 0x414) == 0x148c10
    value = 0x1d03
    transitions = [(value - 0x1a00) & 0xffffffff]
    transitions.append((transitions[-1] - 0x400) & 0xffffffff)
    transitions.append((transitions[-1] - 0x200) & 0xffffffff)
    assert transitions[0] != 0 and transitions[1] != 0
    assert transitions[2] != 0 and transitions[2] != 0x300
    result = {
        'scope': 'Conditional shared-word bridge from 0x129178 to active descriptor writer',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'shared_word': '0xc151475c',
        'branch_arithmetic_for_0x1d03': [f'0x{x:08x}' for x in transitions],
        'registry_screen_1d03': {'row': '0x0061bba8', 'descriptor': '0xc09bb6ac',
                                 'input_callback': '0x00148c10'},
        'limitations': [
            'Input event 2 on the screen-0 callback and all upstream checks are conditional (see pass 50).',
            'The word must remain 0x1d03 at the rereads after 0x148c90 and before 0x1492fc.',
            'Selector 0x1492fc has runtime guards; saved registry membership does not prove its store executes.',
            'No event-0x62 producer, transition order relative to 0x1d00, or pairing result is established.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; shared word and conditional selector path')


if __name__ == '__main__':
    main()
