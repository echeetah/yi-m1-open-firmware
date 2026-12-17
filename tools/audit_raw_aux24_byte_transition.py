#!/usr/bin/env python3
"""Read-only A32 anchors for the conditional c14c7b20 1 -> 2 handoff."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3ad1c: ('ldr', 'r3, [pc, #0x150]'),
    0x3ad20: ('bl', '#0x5cfc8'),
    0x3ad24: ('bne', '#0x3adc0'),
    0x5cfc8: ('ldrb', 'r2, [r3]'),
    0x5cfcc: ('cmp', 'r2, #1'),
    0x3ad5c: ('ldr', 'r2, [r4, #0x10]'),
    0x3ad60: ('bl', '#0x3c478'),
    0x3c478: ('mov', 'r5, lr'),
    0x3c47c: ('bl', '#0x126b24'),
    0x3c480: ('blx', 'r2'),
    0x126b24: ('mov', 'r1, #1'),
    0x126b28: ('mov', 'r0, #0x10'),
    0x3f500: ('ldr', 'r1, [pc, #-0xa68]'),
    0x3f504: ('ldr', 'r2, [pc, #-0xa54]'),
    0x3f508: ('ldrb', 'r1, [r1]'),
    0x3f59c: ('b', '#0xf880'),
    0xf880: ('mov', 'r0, #0'),
    0xf884: ('bx', 'lr'),
    0x3ad64: ('bl', '#0xcf878'),
    0x3ad68: ('bl', '#0xee058'),
    0xcf878: ('ldr', 'r0, [pc, #-0x120]'),
    0xcf87c: ('ldrb', 'r1, [r0]'),
    0xee058: ('add', 'r1, r1, #1'),
    0xee05c: ('strb', 'r1, [r0]'),
    0x3adac: ('ldr', 'r2, [r4, #0x10]'),
    0x3adb4: ('mov', 'r0, #8'),
    0x3adb8: ('blx', 'r2'),
    0x3f2bc: ('ldr', 'r6, [pc, #0x57c]'),
    0x3f2c0: ('bl', '#0x163300'),
    0x163300: ('mov', 'r5, r0'),
    0x163304: ('ldr', 'r0, [r6]'),
    0x3f2c4: ('ldr', 'r1, [pc, #0x5c0]'),
    0x3f2c8: ('cmp', 'r0, r1'),
    0x3f2cc: ('ldreq', 'r1, [pc, #-0x834]'),
    0x3f2d0: ('ldrbeq', 'r0, [r1]'),
    0x3f2d8: ('cmpeq', 'r0, #2'),
    0x3f2dc: ('bne', '#0x3f344'),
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
    for pc, value in {0x3ad1c: 0xc14c7b20, 0xcf878: 0xc14c7b20,
                      0x3f2cc: 0xc14c7b20, 0x3f500: 0xc14c7b20,
                      0x3f2bc: 0xc140e980, 0x3f2c4: 0xc09b25a8,
                      0x3f504: 0xc140e8b4}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    base = 0x52a444
    selected = {}
    for index, callback in ((8, 0x3f2b8), (16, 0x3f500)):
        code = image.u32(base + 8 * index)
        actual_callback = image.u32(base + 8 * index + 4)
        assert code == index and actual_callback == callback
        selected[str(index)] = {'vma': f'0x{base+8*index:08x}',
                                'bytes_hex': image.read(base+8*index, 8).hex(),
                                'callback': f'0x{callback:08x}'}
    callback16 = image.disasm(0x3f500, 0x3f5a0)
    assert all(x['mnemonic'] not in ('bl', 'blx') for x in callback16)
    result = {
        'scope': 'One conditional handoff from [c14c7b20]==1 at 0x3ad20 to a possible 2 at 0x3f2d8; not a runtime trace or full alias proof',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals, 'table_rows': selected,
        'callback16_window': callback16,
        'byte_transition': '0xcf878 reads [c14c7b20] to r1; 0xee058 adds 1 and stores the byte back. If the value remains 1 until this read, it becomes 2.',
        'limitations': [
            'Preconditions at 0x3ad20, 0x3ad64, and 0x3f2d8 are separate moments; intervening and concurrent writers are not exhaustively excluded.',
            'The intervening initialized selector 16 resolves locally to 0x3f500, which reads c14c7b20 but stores other locations in its bounded body.',
            'Later calls between 0xee058 and 0x3f2d8 are not transitively cleared of alias writes.',
            'The callback also requires [c140e980] == c09b25a8 and other guards before any deeper side effects.',
            'No GUI producer, physical key mapping, or pairing outcome is proven.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; conditional 1 -> 2 byte transition; selectors 16 and 8')


if __name__ == '__main__':
    main()
