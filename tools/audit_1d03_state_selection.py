#!/usr/bin/env python3
"""Read-only, bounded audit of one conditional 0x1d03 state-word writer."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x128e48: ('push', '{r4, r5, r6, r7, r8, sl, fp, lr}'),
    0x128e54: ('ldr', 'fp, [pc, #0x374]'),
    0x128e74: ('bl', '#0x14e770'),
    0x128e78: ('mov', 'r7, r0'),
    0x128e80: ('cmp', 'r0, #0'),
    0x128ec0: ('ldr', 'r6, [pc, #0x30c]'),
    0x128ec4: ('mov', 'r8, r0'),
    0x128ec8: ('ldr', 'r4, [r6, #0xc]'),
    0x128f38: ('cmp', 'r8, #0'),
    0x128f3c: ('bne', '#0x129180'),
    0x128f40: ('cmp', 'r7, #1'),
    0x128f44: ('bne', '#0x12907c'),
    0x12907c: ('cmp', 'r7, #0'),
    0x1290b4: ('subs', 'r0, r7, #2'),
    0x1290b8: ('blo', '#0x129180'),
    0x1290bc: ('beq', '#0x1290d0'),
    0x1290c0: ('subs', 'r0, r0, #2'),
    0x1290c4: ('bls', '#0x129144'),
    0x129144: ('add', 'r2, sp, #0xc'),
    0x129158: ('ldr', 'r0, [sl, #0x14]'),
    0x12915c: ('bl', '#0xe75d0'),
    0x129160: ('beq', '#0x129180'),
    0x129164: ('bl', '#0x15edec'),
    0x129168: ('bl', '#0x13369c'),
    0x12916c: ('str', 'r0, [sl, #0x14]'),
    0x129170: ('cmp', 'r4, #0'),
    0x129174: ('ldrne', 'r0, [pc, #0x8c]'),
    0x129178: ('strne', 'r0, [fp]'),
    0x1492ec: ('ldr', 'r1, [pc, #0xabc]'),
    0x1492f0: ('ldr', 'r0, [r1, #0x184]'),
    0x1492f4: ('ldr', 'r0, [r0]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert image.disasm(0x128e54, 0x128e58)[0]['literal']['u32'] == '0xc151475c'
    assert image.disasm(0x128ec0, 0x128ec4)[0]['literal']['u32'] == '0xc1424af0'
    assert image.disasm(0x129174, 0x129178)[0]['literal']['u32'] == '0x00001d03'
    assert image.disasm(0x1492ec, 0x1492f0)[0]['literal']['u32'] == '0xc09bbf58'
    callers = image.branch_candidates([0x128e48])['0x00128e48']
    assert [x['vma'] for x in callers] == [
        '0x0012a748', '0x0012ab50', '0x0012dc74', '0x001335c4', '0x001347bc'
    ]
    result = {
        'scope': 'Conditional state-word assignment 0x1d03, not active GUI descriptor switch',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'direct_branch_to_128e48': callers,
        'state_destination': '0xc151475c',
        'assigned_value': '0x00001d03',
        'selected_branch_local_conditions': [
            'r8=0 from 0x14d820',
            'r7=4 or 5 from 0x14e770 reaches 0x129144 through 0x1290b4..c4',
            '0xe75d0 result nonzero at 0x129160',
            'r4=[0xc1424af0+0xc] nonzero at 0x129170'
        ],
        'limitations': [
            'The stored word at 0xc151475c is distinct from current descriptor at [0xc09bbf58+0x184].',
            'No proof that this assignment activates screen 0x1d03, precedes 0x1d00, or survives to a later BLE write.',
            'Five direct branch candidates do not exclude indirect calls or prove runtime entry.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; {len(callers)} direct branch candidates; state assignment only')


if __name__ == '__main__':
    main()
