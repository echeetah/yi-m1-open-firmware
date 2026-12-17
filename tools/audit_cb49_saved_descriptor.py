#!/usr/bin/env python3
"""Read-only check of cb49's saved-descriptor branch selection."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3a8cc: ('ldr', 'r0, [sl]'),
    0x3a8d0: ('bl', '#0x52f10'),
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
    0x3a908: ('str', 'r0, [r1, #0x10]'),
    0x3a90c: ('ands', 'r4, r4, #0xf0000000'),
    0x3a910: ('beq', '#0x3a9e0'),
    0x3a92c: ('cmp', 'r4, #0xf0000000'),
    0x3a930: ('bne', '#0x3a98c'),
    0x3a98c: ('cmp', 'r4, #0x10000000'),
    0x3a990: ('bne', '#0x3a9cc'),
    0x3a9cc: ('ldr', 'r2, [r6, #0x10]'),
    0x3a9dc: ('bl', '#0xee058'),
    0x3a430: ('ldr', 'r0, [pc, #0xa2c]'),
    0x3a434: ('ldr', 'r1, [r0]'),
    0x52f10: ('push', '{r4, r5, lr}'),
    0x52f18: ('ldr', 'r1, [r5, #8]'),
    0x52f28: ('blx', 'r1'),
    0x3a438: ('mov', 'pc, lr'),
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
    descriptor = 0xc09b25a8
    fields = {f'+0x{off:02x}': f'0x{image.u32(descriptor + off):08x}'
              for off in (0, 8, 12, 16, 24)}
    table = image.u32(descriptor + 8)
    assert table == 0x52992c
    entries = []
    for index in (1, 2):
        row = table + 12 * index
        selected = image.u32(row + 8)
        word = image.u32(selected)
        assert selected == 0xd6228 and word == 0xe92d4cf0
        assert word & 0xf0000000 == 0xe0000000
        entries.append(dict(index=index, row=f'0x{row:08x}',
                            pointer_word_address=f'0x{row + 8:08x}',
                            selected_pointer=f'0x{selected:08x}',
                            selected_first_word=f'0x{word:08x}',
                            selected_high_nibble=f'0x{word & 0xf0000000:08x}'))
    result = {
        'scope': 'Saved c09b25a8 at cb49 branch selection, conditional on fields and index surviving 0x52f10 and other calls',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'saved_descriptor_address': f'0x{descriptor:08x}',
        'saved_descriptor_fields': fields, 'saved_table_rows': entries,
        'conclusion': 'For saved descriptor and index 1 or 2, selected nibble E takes neither F nor 1 post-increment writer branch; it can reach the common tail instead.',
        'limitations': [
            '0x52f10 invokes a runtime function pointer and other calls precede branch selection; descriptor/index may change.',
            'Index 1 or 2 and saved descriptor fields are assumptions at 0x3a8f4, not measured live values.',
            'The selected 0xd6228 is a code address; this local static arithmetic does not establish valid object semantics or actual execution.',
            'An earlier F/1 descriptor followed by a switch to c09b25a8 is not ruled out.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; saved descriptor nibble E at indices 1 and 2')


if __name__ == '__main__':
    main()
