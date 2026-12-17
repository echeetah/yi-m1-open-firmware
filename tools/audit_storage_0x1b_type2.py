#!/usr/bin/env python3
"""Bounded, read-only checks for the 0x1b/type-2 storage request path."""
import json
import sys
from pathlib import Path

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    image = Image()  # checks every trusted section against MANIFEST.json
    expected = {
        0x1d3d08: ('ldr', 'r5, [pc, #0x210]'),
        0x1d3d94: ('strb', 'r1, [r5, #0x88]'),
        0x1d3d9c: ('add', 'r0, r5, #0x78'),
        0x1d3da4: ('bl', '#0x1def3c'),
        0x1da264: ('strb', 'r7, [r5, #0x22c]'),
        0x1da268: ('str', 'sl, [r5, #0x230]'),
        0x1de170: ('add', 'r0, r5, #0x470'),
        0x1de174: ('add', 'fp, r0, r1'),
        0x1de21c: ('strh', 'r4, [fp, #8]'),
        0x1de224: ('str', 'r0, [fp, #0xc]'),
        0x1de244: ('strb', 'r0, [fp]'),
        0x1de254: ('ldr', 'r1, [pc, #0x1f4]'),
        0x1de25c: ('bl', '#0x1df380'),
        0x1df3cc: ('ldrb', 'r0, [r1, #0x10]'),
        0x1df3d8: ('bne', '#0x1df6dc'),
        0x1df6ec: ('ldrb', 'r5, [sl]'),
        0x1df710: ('bl', '#0x18e764'),
        0x1df718: ('add', 'r0, r1, r0'),
        0x1df71c: ('mov', 'pc, r0'),
        0x1df7f0: ('strb', 'r5, [r7, #0x56]'),
        0x1df804: ('ldr', 'r0, [sl, #0xc]'),
        0x1df80c: ('ldrh', 'r0, [sl, #8]'),
        0x1df810: ('strh', 'r0, [r7, #0xc]'),
        0x1df818: ('mov', 'r4, #5'),
        0x1df850: ('bl', '#0x1e0734'),
        0x1df870: ('bl', '#0x1e0438'),
        0x1e041c: ('ldr', 'r0, [r4]'),
        0x1e0420: ('bl', '#0x1fde8c'),
        0x1e0448: ('subs', 'r1, r1, #2'),
        0x1e0450: ('poplo', '{pc}'),
        0x1e0454: ('beq', '#0x1e0468'),
        0x1e0458: ('cmp', 'r3, #2'),
        0x1e045c: ('blo', '#0x1e0524'),
        0x1e0460: ('pophi', '{pc}'),
        0x1e0464: ('b', '#0x1e04ac'),
        0x1e0498: ('bl', '#0x1e081c'),
        0x1e05c8: ('bl', '#0x1e081c'),
        0x1e05f8: ('mov', 'r0, r2'),
        0x1e05fc: ('bl', '#0x1e040c'),
        0x1e081c: ('push', '{r4, r5, r6, r7, lr}'),
    }
    anchors = []
    for address, (mnemonic, operands) in expected.items():
        row = image.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    assert image.u32(0x1d3d08 + 8 + 0x210) == 0xc14545ac
    assert image.u32(0x1de254 + 8 + 0x1f4) == 0xc1454624
    assert image.u32(0x1de16c + 8 + 0x2d4) == 0x734
    assert 0xc14545ac + 0x78 == 0xc1454624
    assert 0xc14545ac + 0x88 == 0xc1454624 + 0x10
    assert 0x470 + 0x734 == 0xba4

    switch_base = 0x8397fe
    keys = list(image.read(switch_base, 13))
    assert keys == [3, 5, 7, 9, 11, 13, 15, 17, 19, 23, 25, 27, 29]
    entries = []
    for index, key in enumerate(keys):
        address = switch_base - (2 * index + 4)
        offset = int.from_bytes(image.read(address, 2), 'little')
        entries.append({'key': key, 'offset': offset,
                        'destination': f'0x{0x1df720 + offset:08x}',
                        'span': image.span(address, 2)})
    assert entries[11]['key'] == 0x1b
    assert entries[11]['destination'] == '0x001df7f0'

    dispatch = []
    for base, pc in ((0x1e047c, 0x1e0480),
                     (0x1e04c0, 0x1e04c4),
                     (0x1e0538, 0x1e053c)):
        row = image.span(base, 10)
        value = image.read(base + 3, 1)[0]
        assert pc + 4 * value == 0x1e05f8
        dispatch.append({'table': row, 'index': 3, 'destination': '0x001e05f8'})

    result = {
        'source': 'derived/trusted; Image() verifies MANIFEST.json SHA-256',
        'method': 'static disassembly and explicit byte assertions; no target execution',
        'anchor_count': len(anchors), 'anchors': anchors,
        'type2_global': '0xc1454624', 'type_byte': '0xc1454634',
        'selector_table': image.span(switch_base, 13),
        'selector_entries': entries, 'index3_dispatch_tables': dispatch,
        'scope': 'initial synchronous dispatch for selector 0x1b; later callbacks and carrier unresolved',
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(anchors)} ARM anchors, 13 selector entries, 3 state tables')


if __name__ == '__main__':
    main()
