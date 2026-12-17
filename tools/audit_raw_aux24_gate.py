#!/usr/bin/env python3
"""Read-only, bounded proof of the local [c1414ce4+0x24] gate.

This is deliberately a path proof, not a complete writer census or runtime trace.
"""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3b654: ('ldr', 'r5, [pc, #-0x7fc]'),
    0x3b658: ('bl', '#0x3c4b8'),
    0x3b65c: ('bne', '#0x3b674'),
    0x3b664: ('bl', '#0x313a90'),
    0x3b668: ('bl', '#0x3c3f8'),
    0x3b66c: ('str', 'ip, [r5, #0x24]'),
    0x313a90: ('mov', 'ip, #0'),
    0x3ae18: ('ldr', 'r5, [pc, #0x40]'),
    0x3ae20: ('bl', '#0x3c4b8'),
    0x3ae24: ('bne', '#0x3ae80'),
    0x3ae44: ('mov', 'r0, #0'),
    0x3ae48: ('str', 'r0, [r5, #0x24]'),
    0x3ae84: ('bl', '#0x3aca4'),
    0x3aca8: ('ldr', 'r4, [pc, #0x1b0]'),
    0x3ad10: ('ldr', 'r2, [r4, #0x24]'),
    0x3ad14: ('cmp', 'r2, #0'),
    0x3ad18: ('beq', '#0x3adc0'),
    0x3ad20: ('bl', '#0x5cfc8'),
    0x3ad24: ('bne', '#0x3adc0'),
    0x3ad28: ('bl', '#0x320aec'),
    0x3ad5c: ('ldr', 'r2, [r4, #0x10]'),
    0x3ad98: ('mov', 'r0, #0x19'),
    0x3ad9c: ('blx', 'r2'),
    0x3adac: ('ldr', 'r2, [r4, #0x10]'),
    0x3adb0: ('mov', 'r1, #2'),
    0x3adb4: ('mov', 'r0, #8'),
    0x3adb8: ('blx', 'r2'),
    0x3b038: ('ldr', 'r4, [pc, #-0x1e0]'),
    0x3b068: ('ldr', 'r7, [pc, #-0x20c]'),
    0x3b070: ('ldr', 'r0, [r7]'),
    0x3b074: ('ldr', 'r0, [r0, #0x18]'),
    0x3b07c: ('cmp', 'r0, #5'),
    0x3b080: ('movgt', 'r2, #1'),
    0x3b084: ('movle', 'r2, #0'),
    0x3b088: ('str', 'r2, [r4, #0x24]'),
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
    for pc, value in {0x3b654: 0xc1414ce4, 0x3ae18: 0xc1414ce4,
                      0x3aca8: 0xc1414ce4, 0x3b038: 0xc1414ce4,
                      0x3b068: 0xc140e980, 0x3ad1c: 0xc14c7b20}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    result = {
        'scope': 'Local A32 path: two zero writers, one conditional 0/1 writer, one nonzero reader; not a global writer census',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'literals': literals,
        'facts': {
            'field_vma': '0xc1414d08',
            'init_zero_in_3b650': '0x313a90 ip=0; 0x3b66c str ip,[r5,#0x24] only when 0x3b65c not taken',
            'init_zero_in_3ae10': '0x3ae44 r0=0; 0x3ae48 str r0,[r5,#0x24] only when 0x3ae24 not taken',
            'conditional_writer_in_3b038': '0x3b070/74 read [[c140e980]+0x18]; 0x3b07c..88 store 1 if signed >5 else 0',
            'reader_in_3aca4': '0x3ad10..18 bypasses nonzero path when field is zero',
            'caller': '0x3ae84 directly calls 0x3aca4',
        },
        'limitations': [
            'Other writers and aliases are not enumerated here.',
            'A32 static paths do not establish scheduling or live RAM values.',
            'Nested calls before the reader may alter field or flags; no whole-program no-write conclusion.',
            'Neither field nor branch is proven to produce GUI event 0x400d0/1 or reach dialog 0x1d00.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; 2 zero writers, 1 conditional 0/1 writer, 1 nonzero reader')


if __name__ == '__main__':
    main()
