#!/usr/bin/env python3
"""Read-only check of state after the conditional cb49 table-byte writer."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3a92c: ('cmp', 'r4, #0xf0000000'),
    0x3a930: ('bne', '#0x3a98c'),
    0x3a948: ('bl', '#0xee058'),
    0x3a94c: ('bl', '#0x126b24'),
    0x3a950: ('blx', 'r2'),
    0x3a954: ('ldr', 'r0, [pc, #0x508]'),
    0x3a958: ('str', 'r7, [r0]'),
    0x3a964: ('ldr', 'r2, [r6, #0x10]'),
    0x3a968: ('bl', '#0x3c58c'),
    0x3a96c: ('blx', 'r2'),
    0x3a974: ('bl', '#0xc4404'),
    0x3a978: ('mov', 'r0, #0xd'),
    0x3a97c: ('blx', 'r2'),
    0x3a980: ('cmn', 'r0, #1'),
    0x3a984: ('bne', '#0x3a9cc'),
    0x3a988: ('b', '#0x3a9e0'),
    0x3a98c: ('cmp', 'r4, #0x10000000'),
    0x3a990: ('bne', '#0x3a9cc'),
    0x3a9a8: ('str', 'r7, [r0]'),
    0x3a9c4: ('bl', '#0xee058'),
    0x3a9c8: ('bl', '#0x3c478'),
    0x3a9cc: ('ldr', 'r2, [r6, #0x10]'),
    0x3a9d0: ('bl', '#0x2f5608'),
    0x3a9d4: ('blx', 'r2'),
    0x3a9d8: ('bl', '#0xcf878'),
    0x3a9dc: ('bl', '#0xee058'),
    0x3a9e0: ('mov', 'r0, r4'),
    0x3f3b4: ('push', '{r4, lr}'),
    0x3f414: ('bl', '#0x3f42c'),
    0x3f418: ('mov', 'r0, r4'),
    0x3f41c: ('blx', 'r1'),
    0x3f420: ('cmn', 'r0, #2'),
    0x3f424: ('mvneq', 'r0, #0'),
    0x3f428: ('pop', '{r4, pc}'),
    0x3f42c: ('ldr', 'r1, [pc, #0x40c]'),
    0x3f430: ('ldr', 'r1, [r1]'),
    0x3f434: ('ldr', 'r1, [r1, #0x10]'),
    0x3f438: ('ldr', 'r1, [r1, #8]'),
    0x3f43c: ('ldr', 'r0, [pc, #-0x98c]'),
    0x3f440: ('str', 'r1, [r0, #0x40]'),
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
    for pc, value in {0x3a954: 0xc140e980,
                      0x3f42c: 0xc140e980,
                      0x3f43c: 0xc140e8b4}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    base = 0x52a444
    assert image.u32(base + 13 * 8) == 13
    assert image.u32(base + 13 * 8 + 4) == 0x3f3b4
    assert image.u32(0xc09b25a8) == 0x10002010
    assert image.u32(0xc09b25a8) & 0xf0000000 == 0x10000000
    assert 0xc140e8b4 + 0x40 == 0xc140e8f4
    result = {
        'scope': 'Local cb49 post-writer state under preserved callback table and normal returns',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals,
        'selector13_callback': '0x0003f3b4',
        'saved_descriptor_flags_c09b25a8': '0x10002010',
        'outcomes': [
            'F-nibble route: index 2 at the second selector; 0x3a958 replaces c140e980 with r7.',
            'Selector 13 callback 0x3f3b4 uses 0x3f42c/0x3f440 to replace c140e8f4 from the current descriptor nested pointer.',
            'F-nibble route exits with index 2 if selected callback returns -1, or -2 mapped to -1, subject to nested calls.',
            'Otherwise the common 0x3a9d8/0x3a9dc tail can increment index 2 to 3.',
            'One-nibble route also reaches common tail after its post-increment selector, so index can become 3.',
            'Saved c09b25a8 has one-nibble flags and cannot be the F-nibble r7 at its earlier high-nibble comparison.'
        ],
        'limitations': [
            'Runtime descriptor, selected selector-13 callback, return value, and concurrent writes are unknown.',
            'A later ff01 route needs current c140e8f4=dac74, which this audit does not reestablish.',
            'Index byte at final return is conditional; no raw-to-GUI or pairing effect is established.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; post-writer callback/index split')


if __name__ == '__main__':
    main()
