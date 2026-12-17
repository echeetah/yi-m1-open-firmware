#!/usr/bin/env python3
"""Read-only resolution of the initialized callback slot used by raw 0x3b650."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3b654: ('ldr', 'r5, [pc, #-0x7fc]'),
    0x3b658: ('bl', '#0x3c4b8'),
    0x3b65c: ('bne', '#0x3b674'),
    0x3b660: ('bl', '#0x3a44c'),
    0x3b664: ('bl', '#0x313a90'),
    0x3b668: ('bl', '#0x3c3f8'),
    0x3b66c: ('str', 'ip, [r5, #0x24]'),
    0x3b670: ('bl', '#0x3c50c'),
    0x3b674: ('bl', '#0x1a354'),
    0x3b678: ('bl', '#0xb7a38'),
    0x3b67c: ('beq', '#0x3b68c'),
    0x3b680: ('ldr', 'r2, [r5, #0x10]'),
    0x3b684: ('bl', '#0x8d7d4'),
    0x3b688: ('bl', '#0xc43b0'),
    0x3c4b8: ('ldr', 'r0, [r5, #0x18]'),
    0x3c4bc: ('cmp', 'r0, #0'),
    0x3a44c: ('mov', 'r4, lr'),
    0x3a458: ('bl', '#0x3a3d4'),
    0x3a45c: ('bl', '#0x3f16c'),
    0x3a460: ('bl', '#0x3a414'),
    0x3a3d4: ('ldr', 'r0, [pc, #0xa78]'),
    0x3a3d8: ('str', 'r0, [r5, #0x18]'),
    0x3f16c: ('ldr', 'r0, [pc, #0x708]'),
    0x3a414: ('ldr', 'r1, [pc, #0xa3c]'),
    0x3a418: ('str', 'r0, [r5, #0x1c]'),
    0x3a41c: ('str', 'r1, [r5, #0x10]'),
    0x313a90: ('mov', 'ip, #0'),
    0x313a94: ('mov', 'r1, ip'),
    0x3c3fc: ('strh', 'r1, [r5, #0x20]'),
    0x3c408: ('bl', '#0x3a484'),
    0x3c40c: ('strhne', 'r1, [r5, #0x20]'),
    0x3a484: ('ldr', 'r2, [r0, r1, lsl #3]'),
    0x3a488: ('ldr', 'r3, [pc, #0x9cc]'),
    0x3a48c: ('cmp', 'r2, r3'),
    0x3a490: ('addne', 'r1, r1, #1'),
    0x8d7d4: ('mov', 'r1, #0'),
    0x8d7d8: ('mov', 'r0, #0x18'),
    0x3c50c: ('mov', 'r0, #1'),
    0x3c510: ('strh', 'r0, [r5, #0x28]'),
    0xc43b4: ('blx', 'r2'),
    0xc43b8: ('cmp', 'r0, #1'),
    0x3a500: ('push', '{r4, r5, r6, lr}'),
    0x3a504: ('bl', '#0x3a3e0'),
    0x3a508: ('bl', '#0x3c570'),
    0x3a554: ('ldrh', 'r2, [r4, #0x20]'),
    0x3a55c: ('cmp', 'r5, r2'),
    0x3a560: ('bhs', '#0x3a56c'),
    0x3a570: ('ldr', 'r1, [r4, #0x1c]'),
    0x3a574: ('add', 'r1, r1, r5, lsl #3'),
    0x3a578: ('ldr', 'r1, [r1, #4]'),
    0x3a584: ('blxne', 'r1'),
    0x3f8bc: ('ldr', 'r1, [pc, #0xb30]'),
    0x3f8c0: ('ldrsb', 'r2, [r1, #0x38]'),
    0x3f8c4: ('mov', 'r0, #0'),
    0x3f8c8: ('cmp', 'r2, #1'),
    0x3f8cc: ('ldreq', 'r1, [r1, #0x40]'),
    0x3f8d0: ('ldreq', 'r2, [pc, #0xb20]'),
    0x3f8d4: ('cmpeq', 'r1, r2'),
    0x3f8d8: ('ldreq', 'r3, [pc, #-0xa0]'),
    0x3f8dc: ('ldreq', 'r2, [pc, #0xb18]'),
    0x3f8e0: ('ldreq', 'r1, [r3]'),
    0x3f8e4: ('cmpeq', 'r1, r2'),
    0x3f8e8: ('b', '#0x19ea8'),
    0x19ea8: ('moveq', 'r0, #1'),
    0x19eac: ('bx', 'lr'),
}


def fmt(value):
    return f'0x{value:08x}'


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (pc, row, expected)
        anchors.append(row)
    literals = {pc: image.disasm(pc, pc + 4)[0]['literal']['u32']
                for pc in (0x3b654, 0x3f16c, 0x3a414, 0x3a488, 0x3f8bc)}
    assert literals == {0x3b654: fmt(0xc1414ce4), 0x3f16c: fmt(0x52a444),
                        0x3a414: fmt(0x3a500), 0x3a488: fmt(0xffff),
                        0x3f8bc: fmt(0xc140e8b4)}, literals
    assert image.disasm(0x3a3d4, 0x3a3d8)[0]['literal']['u32'] == fmt(0x528c5c)

    table = []
    base = 0x52a444
    for index in range(64):
        code = image.u32(base + 8 * index)
        callback = image.u32(base + 8 * index + 4)
        table.append(dict(index=index, vma=fmt(base + 8 * index),
                          code=fmt(code), callback=fmt(callback),
                          bytes_hex=image.read(base + 8 * index, 8).hex()))
        if code == 0xffff:
            break
    assert len(table) == 28 and table[-1]['code'] == fmt(0xffff)
    assert [int(row['code'], 16) for row in table[:-1]] == list(range(27))
    assert int(table[24]['callback'], 16) == 0x3f8bc
    assert image.disasm(0x3f8d0, 0x3f8d4)[0]['literal']['u32'] == fmt(0x5f2fc)
    assert image.disasm(0x3f8d8, 0x3f8dc)[0]['literal']['u32'] == fmt(0xc140e980)
    assert image.disasm(0x3f8dc, 0x3f8e0)[0]['literal']['u32'] == fmt(0xc09b1198)
    selected_window = image.disasm(0x3f8bc, 0x3f8ec)
    assert all(not row['mnemonic'].startswith(('str', 'stm', 'swp'))
               and row['mnemonic'] not in ('bl', 'blx') for row in selected_window)
    result = dict(
        scope='Initialized subroute only: raw callback -> 0x3b650 -> indirect callback with selector 0x18; not whole-function or live-RAM proof',
        manifest_sha256=sha((image.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors, literals={fmt(pc): value for pc, value in literals.items()},
        table=table, selected_index=24, selected_code=fmt(0x18),
        selected_callback=fmt(0x3f8bc),
        selected_callback_window=selected_window,
        limitations=[
            'Initial setup is conditional on [c1414ce4+0x18] == 0 and normal helper returns.',
            'Later or alternate writers may replace [c1414ce4+0x10], [+0x1c] or [+0x20].',
            '0x3b650 has other nested callees and a conditional store at +0x24; only one indirect call is resolved.',
            'The selected callback is a local predicate, but the surrounding path may have side effects.',
            'Active raw callback registration, runtime table, hardware raw code and GUI event are unobserved.'
        ])
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} anchors, {len(table)-1} table entries, selector 0x18 -> 0x3f8bc')


if __name__ == '__main__':
    main()
