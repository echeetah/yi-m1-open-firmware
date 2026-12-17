#!/usr/bin/env python3
"""Read-only bounded census of direct consumers of staged BLE callback 0x163be8."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x163c3c: ('ldr', 'r0, [pc, #0x27c]'),
    0x163c44: ('str', 'r0, [sp]'),
    0x28198: ('ldr', 'r0, [pc, #-0x74]'),
    0x2819c: ('mov', 'r2, #0x20'),
    0x281a0: ('bl', '#0x18dbb0'),
    0x27714: ('ldr', 'r5, [pc, #0xa0c]'),
    0x27728: ('ldr', 'r0, [pc, #0x9fc]'),
    0x2772c: ('mov', 'r1, #8'),
    0x27730: ('bl', '#0x18df70'),
    0x27b54: ('ldr', 'r1, [pc, #0x5cc]'),
    0x27b58: ('ldr', 'r0, [r1, #0x18]'),
    0x27b94: ('ldr', 'r0, [pc, #0x590]'),
    0x27b98: ('bl', '#0x27a18'),
    0x27bec: ('ldr', 'r1, [pc, #0x534]'),
    0x27bf0: ('bl', '#0x33f6c'),
    0x33f6c: ('ldr', 'r0, [r1]'),
    0x27a20: ('mov', 'r6, r0'),
    0x27a40: ('ldr', 'r2, [r6, #0x14]'),
    0x27a44: ('add', 'r1, r6, #4'),
    0x27a48: ('bl', '#0x28e18'),
    0x27a4c: ('ldr', 'r0, [r6, #0x14]'),
    0x27a54: ('ldr', 'r1, [r6, #0x18]'),
    0x27a84: ('ldr', 'r1, [r6, #0x1c]'),
    0x28e1c: ('add', 'r0, sp, #0x2c'),
    0x28e20: ('bl', '#0x18dbb0'),
    0x27ca4: ('ldr', 'sl, [pc, #0x480]'),
    0x27cac: ('ldr', 'r0, [sl, #0x14]'),
    0x27ce8: ('add', 'r1, sl, #4'),
    0x27d08: ('ldr', 'sl, [pc, #0x45c]'),
    0x28008: ('ldr', 'r5, [pc, #0x118]'),
    0x28094: ('str', 'r0, [r5, #0x18]'),
}

LITERALS = {
    0x163c3c: 0x163be8,
    0x28198: 0xc1413b54,
    0x27714: 0xc1413b38,
    0x27728: 0xc1413b54,
    0x27b54: 0xc1413b38,
    0x27b94: 0xc1413b54,
    0x27bec: 0xc1413b38,
    0x27ca4: 0xc1413b54,
    0x28008: 0xc1413b38,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, value in LITERALS.items():
        assert int(im.disasm(pc, pc+4)[0]['literal']['u32'], 16) == value
    values = (0xc1413b38, 0xc1413b54, 0x163be8)
    literal_words = {}
    for value in values:
        sections = {}
        for name, blob in im.blobs.items():
            positions = [BASES[name]+i for i in range(0, len(blob)-3, 4)
                         if struct.unpack_from('<I', blob, i)[0] == value]
            sections[name] = [f'0x{a:08x}' for a in positions]
        literal_words[f'0x{value:08x}'] = sections
    assert literal_words['0xc1413b38'] == {'text':['0x00028128'], 'rodata':[], 'data':[]}
    assert literal_words['0xc1413b54'] == {'text':['0x0002812c'], 'rodata':[], 'data':[]}
    assert literal_words['0x00163be8'] == {'text':['0x00163ec0'], 'rodata':[], 'data':[]}
    referenced_literal_words = {0x28128, 0x2812c}
    xrefs = []
    for row in im.disasm(0x27128, 0x2912c):
        lit = row.get('literal')
        if lit and int(lit['vma'], 16) in referenced_literal_words:
            xrefs.append(row)
    assert [r['vma'] for r in xrefs] == [
        '0x00027714','0x00027728','0x00027b54','0x00027b94',
        '0x00027bec','0x00027ca4','0x00028008','0x00028198']
    a18 = im.disasm(0x27a18,0x27adc)
    assert not any(r['operands'].startswith(('r0, [r6]','r1, [r6]','r2, [r6]','r3, [r6]')) for r in a18)
    stage_uses = [r for r in im.disasm(0x27ca4,0x27d0c) if 'sl' in r['operands']]
    assert [r['vma'] for r in stage_uses] == ['0x00027ca4','0x00027cac','0x00027ce8','0x00027d08']
    characteristic_rows = {}
    for index, suffix, expected_property in ((0,'a0',0x08),(6,'a7',0x10)):
        address = 0xc09c3828 + index*0x1c
        assert im.u32(address+0x14) == expected_property
        characteristic_rows[suffix] = im.span(address,0x1c)
    windows = {}
    for name,start,end in (
        ('callback_saved',0x163c38,0x163c5c),
        ('staging_init',0x2770c,0x27738),
        ('staging_copy',0x28188,0x281a8),
        ('staging_to_registration',0x27b8c,0x27ba0),
        ('registration_reader',0x27a18,0x27adc),
        ('registration_copy_helper',0x28e18,0x28e28),
        ('other_staging_reader',0x27ca4,0x27d0c),
        ('base_reader',0x27be8,0x27c04),
        ('base_check_helper',0x33f6c,0x33f78),
    ):
        windows[name] = im.disasm(start,end)
    result = {
        'scope': 'Exact aligned saved pointer words and direct PC-literal xrefs to BLE staging/base; bounded consumer windows',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literal_words': literal_words,
        'pc_literal_xrefs': xrefs,
        'registration_reader_r6_uses': [r for r in a18 if 'r6' in r['operands']],
        'other_staging_reader_sl_uses': stage_uses,
        'saved_characteristic_rows': characteristic_rows,
        'windows': windows,
        'limits': [
            'No direct load of staging first word in the enumerated literal-xref readers; this is not a whole-program no-caller proof.',
            'Computed addresses, copied aliases, asynchronous consumers, Thumb/other images, and runtime rewrites are not excluded.',
            'ATT authorization and first-pair runtime behavior are not measured.',
            'The saved property values 0x08/0x10 are not a proof of the ATT security or bonding policy.',
        ],
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; {len(xrefs)} PC-literal xrefs; staged callback first word not directly read in bounded consumers')


if __name__ == '__main__':
    main()
