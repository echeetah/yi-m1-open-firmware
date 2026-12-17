#!/usr/bin/env python3
"""Read-only parent/child descriptor and cb49 one-nibble state audit."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3a8d4: ('bl', '#0x3a430'),
    0x3a8d8: ('ldr', 'r7, [sl]'),
    0x3a8dc: ('ldr', 'r0, [r1, #0xc]'),
    0x3a8e0: ('ldrb', 'r0, [r0, r7]'),
    0x3a8e4: ('ands', 'r0, r0, #1'),
    0x3a8e8: ('bne', '#0x3a9e0'),
    0x3a8f4: ('ldr', 'r2, [r1, #8]'),
    0x3a8f8: ('rsb', 'r0, r7, r7, lsl #2'),
    0x3a8fc: ('add', 'r0, r2, r0, lsl #2'),
    0x3a900: ('ldr', 'r7, [r0, #8]'),
    0x3a904: ('ldr', 'r4, [r7]'),
    0x3a98c: ('cmp', 'r4, #0x10000000'),
    0x3a990: ('bne', '#0x3a9cc'),
    0x3a994: ('mov', 'r0, r7'),
    0x3a998: ('bl', '#0x3a670'),
    0x3a9a0: ('bl', '#0x3c478'),
    0x3a9a4: ('ldr', 'r0, [pc, #0x4b8]'),
    0x3a9a8: ('str', 'r7, [r0]'),
    0x3a9ac: ('ldr', 'r0, [r7, #0x14]'),
    0x3a9b0: ('str', 'r0, [sl]'),
    0x3a9b8: ('bl', '#0x3a670'),
    0x3a9bc: ('bl', '#0xcf878'),
    0x3a9c4: ('bl', '#0xee058'),
    0x3a9c8: ('bl', '#0x3c478'),
    0x3a9d8: ('bl', '#0xcf878'),
    0x3a9dc: ('bl', '#0xee058'),
    0xcf878: ('ldr', 'r0, [pc, #-0x120]'),
    0xcf87c: ('ldrb', 'r1, [r0]'),
    0xee058: ('add', 'r1, r1, #1'),
    0xee05c: ('strb', 'r1, [r0]'),
    0x3f528: ('ldr', 'r3, [pc, #-0xa84]'),
    0x3f52c: ('ldr', 'r0, [r3]'),
    0x3f530: ('strb', 'r0, [ip, #0x30]'),
}


def fields(image, addr):
    return {f'+0x{offset:02x}': f'0x{image.u32(addr + offset):08x}'
            for offset in (0, 8, 12, 16, 20, 24)}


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
    parent = 0xc09b16d8
    table = image.u32(parent + 8)
    assert table == 0x5296ec
    assert image.u32(parent + 12) == 0
    assert image.u32(parent + 24) == 3
    rows = []
    for index, chosen in ((0, 0xc09b15e8), (1, 0xc09b1678), (2, 0xc09b25a8)):
        row_address = table + 12 * index
        assert image.u32(row_address + 8) == chosen
        rows.append(dict(index=index, row=f'0x{row_address:08x}',
                         selected=f'0x{chosen:08x}',
                         selected_fields=fields(image, chosen)))
    assert image.u32(0xc09b1678 + 20) == 0
    assert image.u32(0xc09b25a8 + 20) == 0
    assert image.u32(0xc09b1678) & 0xf0000000 == 0x10000000
    assert image.u32(0xc09b25a8) & 0xf0000000 == 0x10000000
    assert 0xc140e8b4 + 0x30 + 2 == 0xc140e8e6
    result = {
        'scope': 'Saved parent descriptor c09b16d8 as a conditional cb49 one-nibble candidate',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'parent_address': f'0x{parent:08x}',
        'parent_fields': fields(image, parent), 'parent_table_rows': rows,
        'facts': [
            'At index 1 the saved parent table selects c09b1678 with high nibble 1.',
            'At index 2 the saved parent table selects c09b25a8 with high nibble 1.',
            'Saved parent [+0xc] is null; cb49 dereferences it before selecting either row.',
            'In one-nibble branch 0x3a9a8 replaces c140e980 with the selected child.',
            '0x3a9b0 writes child [+0x14], saved as zero for both rows, into c140e97c before the second 0x3a670 and post-increment selector.',
            'If index is 1 and remains so until 0x3a9c4, the post-increment selector sees index 2; its table-byte store takes the current word c140e97c, whose value after 0x3a670 is unproved.'
        ],
        'limitations': [
            'A runtime writer would have to populate the saved-null parent [+0xc] before cb49 can pass its ldrb guard.',
            'The two 0x3a670 calls and indirect selector calls can change c140e97c, current descriptor, index or other state.',
            'No live invocation, callback result, GUI event, or touchless confirmation is established.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; parent/child candidate with null guard and word reset')


if __name__ == '__main__':
    main()
