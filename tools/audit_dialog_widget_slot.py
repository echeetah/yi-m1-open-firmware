#!/usr/bin/env python3
"""Read-only A32 evidence for the two widget slots of dialog 0x1d00."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

FIRST = 0xc144d074
SECOND = 0xc144d120
DESCRIPTOR = 0xc09ccc58
GATE = 0xc09cd0a8

ANCHORS = {
    0x149c20: ('ldr', 'r0, [r6, #0x184]'),
    0x149c24: ('ldr', 'r2, [r0, #0x414]'),
    0x149c28: ('mov', 'r1, r5'),
    0x149c2c: ('blx', 'r2'),
    0x1859c8: ('mov', 'sl, r0'),
    0x1859cc: ('mov', 'r0, #7'),
    0x1859d0: ('ldr', 'r5, [pc, #0x8b0]'),
    0x1859dc: ('str', 'r3, [r5, #0x28]'),
    0x1859e0: ('stm', 'r5, {r0, r3, sl, fp}'),
    0x185a0c: ('ldrne', 'r7, [pc, #0x87c]'),
    0x185a40: ('ldr', 'r7, [pc, #0x848]'),
    0x185a7c: ('mov', 'r4, #2'),
    0x185ac8: ('str', 'r0, [r5, #0x3c]!'),
    0x185b10: ('sub', 'r0, r5, #0x3c'),
    0x185b14: ('str', 'r0, [sl, #8]'),
    0x185b18: ('mov', 'r0, #7'),
    0x185b20: ('stm', 'r7, {r0, r5, sl, fp}'),
    0x185b24: ('str', 'r5, [r7, #0x28]'),
    0x185b58: ('str', 'r0, [r7, #0x3c]!'),
    0x185b9c: ('str', 'r4, [sl, #0x40c]'),
    0x185ba0: ('sub', 'r0, r7, #0x3c'),
    0x185ba4: ('str', 'r0, [sl, #0xc]'),
    0x185d0c: ('ldr', 'r0, [pc, #0x588]'),
    0x185d10: ('bl', '#0x1859bc'),
    0x185d38: ('ldr', 'r0, [pc, #0x548]'),
    0x185d3c: ('bl', '#0x14aa90'),
    0x185d40: ('ldr', 'r0, [pc, #0x548]'),
    0x185d44: ('bl', '#0x14aa90'),
    0x186004: ('bl', '#0x172d6c'),
    0x10aa3c: ('mov', 'r6, r0'),
    0x186018: ('ldr', 'r0, [pc, #0x2ac]'),
    0x18601c: ('ldr', 'r2, [r7, #8]'),
    0x186020: ('ldr', 'r5, [pc, #0x290]'),
    0x186028: ('cmp', 'r0, #0xc'),
    0x18602c: ('bhs', '#0x18610c'),
    0x18606c: ('ldr', 'r0, [r7, #0xc]'),
    0x186074: ('bl', '#0x14b690'),
    0x186080: ('bl', '#0x172dcc'),
    0x186090: ('bl', '#0x14a19c'),
    0x186094: ('cmp', 'r0, #0'),
    0x1860a0: ('add', 'r0, r6, r7, lsl #2'),
    0x1860a4: ('ldr', 'r0, [r0, #8]'),
    0x1860a8: ('ldr', 'r1, [pc, #0x1d8]'),
    0x1860b8: ('ldr', 'r2, [pc, #0x1d0]'),
    0x1860bc: ('cmp', 'r2, r0'),
    0x1860c0: ('bl', '#0xff27c'),
    0x1860c4: ('str', 'r2, [r5]'),
    0x186118: ('push', '{r4, r5, r6, lr}'),
    0x186124: ('ldr', 'r2, [ip, #4]'),
    0x186144: ('blne', '#0x186000'),
    0x14a1d4: ('add', 'r1, ip, r1, lsl #2'),
    0x14a1d8: ('ldr', 'r6, [r1, #8]'),
    0x14a1e0: ('ldrh', 'sl, [r2, #4]'),
    0x14a1e8: ('ldrsh', 'r7, [r2, #6]'),
    0x14a210: ('ldr', 'r0, [r6]'),
    0x14a220: ('add', 'r1, pc, #4'),
    0x14a224: ('ldrb', 'r1, [r1, r0]'),
    0x14a228: ('add', 'pc, pc, r1, lsl #2'),
    0x14a3a4: ('b', '#0x14a3b8'),
    0x14a3b8: ('bl', '#0x14a484'),
    0x14a3bc: ('ldrheq', 'r2, [r6, #0x2c]'),
    0x14a3c0: ('ldrheq', 'r3, [r6, #0x30]'),
    0x14a3c4: ('ldrheq', 'r4, [r6, #0x34]'),
    0x14a3c8: ('ldrheq', 'r5, [r6, #0x38]'),
    0x14a3a8: ('bl', '#0x14a490'),
    0x14a3ac: ('bl', '#0x14a468'),
    0x14a3d4: ('mov', 'fp, #1'),
    0x14a484: ('ldr', 'r0, [r6, #0x28]'),
    0x14a490: ('stm', 'sp, {r4, r5}'),
    0x14a49c: ('mov', 'r0, sl'),
    0x14a468: ('mov', 'r6, lr'),
    0x14a46c: ('bl', '#0x14d83c'),
    0x14d848: ('add', 'ip, r2, ip'),
    0x14d84c: ('cmp', 'r0, ip'),
    0x14d854: ('cmp', 'r0, r2'),
    0x14d85c: ('add', 'r0, r3, r4'),
    0x14d860: ('cmp', 'r1, r0'),
    0x14d868: ('cmp', 'r1, r3'),
    0xff27c: ('moveq', 'r2, #1'),
    0xff280: ('movne', 'r2, #2'),
    0xed8e0: ('ldrsh', 'r1, [r4, #6]'),
    0xed8e8: ('ldrshge', 'r0, [r4, #8]'),
    0xed8f4: ('strh', 'r1, [sp, #4]'),
    0xed8fc: ('strh', 'r0, [sp, #6]'),
    0xed90c: ('str', 'r2, [sp]'),
    0xed91c: ('strhge', 'r1, [sp, #8]'),
    0xed924: ('bl', '#0x11b9d8'),
    0xed928: ('bl', '#0x253b4'),
    0x11b9d8: ('mov', 'r1, sp'),
    0x11b9dc: ('mov', 'r0, r5'),
    0x25410: ('str', 'r5, [sp, #0x68]'),
    0x25418: ('add', 'r0, sp, #0x6c'),
    0x25420: ('bl', '#0x18dbb0'),
    0x25304: ('str', 'r0, [sp, #8]'),
    0x25308: ('add', 'r1, sp, #0x14'),
    0x2530c: ('str', 'r1, [sp, #0xc]'),
    0x25324: ('addeq', 'r0, sp, #8'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x14e3b8: ('ldr', 'r1, [r4, #4]'),
    0x14e3c0: ('str', 'r1, [sp, #0x38]'),
    0x14e4b0: ('bl', '#0x14dd5c'),
    0x14dd68: ('bl', '#0x14dec8'),
    0x14dec8: ('mov', 'r5, r0'),
    0x14de38: ('str', 'r5, [sp, #0x2c]'),
    0x14de40: ('add', 'r1, sp, #0x20'),
    0x14b6a0: ('bl', '#0x26448'),
    0x26464: ('ldrls', 'r0, [r1, #4]'),
    0x14b6a8: ('ldr', 'r1, [r0]'),
    0x14b6ac: ('str', 'r1, [r4]'),
}

LITERALS = {
    0x1859d0: FIRST, 0x185a0c: SECOND, 0x185a40: SECOND,
    0x185d0c: DESCRIPTOR, 0x185d38: FIRST, 0x185d40: SECOND,
    0x186018: 0x400d0, 0x186020: GATE,
    0x1860a8: FIRST, 0x1860b8: SECOND,
}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    for addr, value in LITERALS.items():
        row = im.disasm(addr, addr+4)[0]
        assert row['literal']['u32'] == f'0x{value:08x}', row
    assert FIRST + 0x3c == 0xc144d0b0
    assert SECOND + 0x3c == 0xc144d15c
    type_seven_offset = im.read(0x14a22c + 7, 1)[0]
    assert type_seven_offset == 0x5d
    type_seven_target = 0x14a230 + type_seven_offset * 4
    assert type_seven_target == 0x14a3a4
    windows = {
        'callback_handoff': [(0x149c20, 0x149c30), (0x186118, 0x186148)],
        'initializer_call': [(0x185d0c, 0x185d48)],
        'widget_slots_and_count': [(0x1859bc, 0x185a20), (0x185a40, 0x185a80),
                                   (0x185ac4, 0x185b1c), (0x185b18, 0x185ba8)],
        'event_to_hit_test_to_gate': [(0x186000, 0x186108), (0x10aa3c, 0x10aa48),
                                      (0x172dcc, 0x172dd8), (0x14a19c, 0x14a22c),
                                      (0x14a3a4, 0x14a3ec), (0x14a468, 0x14a4a4),
                                      (0x14d83c, 0x14d878), (0xff27c, 0xff288)],
        'coordinate_payload_carrier': [(0xed8e0, 0xed92c), (0x11b9d8, 0x11b9e4),
                                       (0x2540c, 0x25424), (0x25304, 0x2532c),
                                       (0x14e3b4, 0x14e3c4), (0x14e4ac, 0x14e4b4),
                                       (0x14dd64, 0x14dd70), (0x14de2c, 0x14de48),
                                       (0x26448, 0x2646c), (0x14b690, 0x14b6b8)],
    }
    result = {
        'scope': 'Conditional A32 static path. No runtime widget identity, raw-button producer, live RAM state, or camera behavior established.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literal_values': {f'0x{k:08x}': f'0x{v:08x}' for k, v in LITERALS.items()},
        'slot_equations': {
            'descriptor_plus_8': f'0x{FIRST:08x}',
            'descriptor_plus_c': f'0x{SECOND:08x}',
            'descriptor_plus_40c': 2,
        },
        'type_seven_jump': {'table_byte_address': '0x0014a233',
                            'table_byte': f'0x{type_seven_offset:02x}',
                            'computed_target': f'0x{type_seven_target:08x}',
                            'widget_type': 7},
        'windows': {name: [im.disasm(start, end) for start, end in ranges]
                    for name, ranges in windows.items()},
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} anchors, {len(LITERALS)} literal identities, 2 slots, type-7 jump')


if __name__ == '__main__':
    main()
