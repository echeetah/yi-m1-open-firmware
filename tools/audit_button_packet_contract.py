#!/usr/bin/env python3
"""Verify one factory packet-to-raw-input path without executing target code."""
import json
import sys
from pathlib import Path

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    image = Image()
    anchors = {
        0x25ce0: ('push', '{r4, lr}'),
        0x25ce4: ('mov', 'r4, r0'),
        0x25cf8: ('ldrb', 'r1, [r4, #5]'),
        0x25cfc: ('subs', 'r1, r1, #5'),
        0x25d00: ('moveq', 'r0, #0xc'),
        0x25d04: ('beq', '#0x25d28'),
        0x25d08: ('subs', 'r1, r1, #1'),
        0x25d0c: ('moveq', 'r0, #0xd'),
        0x25d10: ('beq', '#0x25d28'),
        0x25d14: ('subs', 'r1, r1, #0x57'),
        0x25d18: ('moveq', 'r0, #0xe'),
        0x25d1c: ('beq', '#0x25d28'),
        0x25d20: ('cmp', 'r1, #1'),
        0x25d24: ('moveq', 'r0, #0xf'),
        0x25d28: ('bleq', '#0x26c38'),
        0x26c38: ('push', '{r4, lr}'),
        0x26c40: ('mov', 'r2, #0x20c'),
        0x26c44: ('mov', 'r4, r0'),
        0x26c48: ('ldr', 'r1, [pc, #0x194]'),
        0x26c4c: ('mov', 'r0, sp'),
        0x26c50: ('bl', '#0x18dbb0'),
        0x26c54: ('str', 'r4, [sp]'),
        0x26c5c: ('bl', '#0x26e24'),
        0x26c60: ('bl', '#0x198eec'),
        0x26c64: ('bl', '#0x350a20'),
        0x26c68: ('bne', '#0x26c88'),
        0x26c6c: ('ldr', 'r2, [pc, #0x134]'),
        0x26c70: ('bl', '#0x3509c0'),
        0x26c74: ('mov', 'r2, #0x20c'),
        0x26c78: ('bl', '#0x126d88'),
        0x26a98: ('mov', 'r2, #0x20c'),
        0x26a90: ('ldr', 'r2, [pc, #0x310]'),
        0x26a94: ('bl', '#0x3509c0'),
        0x26a9c: ('bl', '#0x126e08'),
        0x26aa0: ('cmp', 'r0, #0'),
        0x26aa4: ('bne', '#0x26b14'),
        0x26aa8: ('ldr', 'r0, [sp]'),
        0x26aac: ('sub', 'r1, r0, #0x15'),
        0x26ab0: ('cmp', 'r1, #1'),
        0x26ab4: ('bhi', '#0x26ae4'),
        0x26ac8: ('ldr', 'r0, [sp]'),
        0x26ae4: ('add', 'r1, sp, #0x20c'),
        0x26ae8: ('bl', '#0x268d4'),
        0x26aec: ('cmp', 'r0, #0'),
        0x26af0: ('beq', '#0x26b0c'),
        0x26af4: ('add', 'r0, sp, #0x20c'),
        0x26af8: ('bl', '#0xaa618'),
        0x268dc: ('bl', '#0x2fe4cc'),
        0x268e0: ('mov', 'ip, r0'),
        0x268e4: ('mov', 'r4, #0xd'),
        0x268e8: ('mov', 'r5, #8'),
        0x268ec: ('subs', 'r3, r2, #1'),
        0x268f0: ('cmp', 'r3, #0x13'),
        0x268f8: ('add', 'r8, pc, #4'),
        0x268fc: ('ldrb', 'r8, [r8, r3]'),
        0x26900: ('add', 'pc, pc, r8, lsl #2'),
        0x26988: ('strb', 'r4, [r1, #2]'),
        0x2698c: ('strb', 'r5, [r1, #3]'),
        0x26990: ('mov', 'r2, #0x6d'),
        0x26994: ('b', '#0x269c4'),
        0x26998: ('strb', 'r5, [r1, #3]'),
        0x2699c: ('strb', 'r2, [r1, #2]'),
        0x269a0: ('mov', 'r2, #0x71'),
        0x269a4: ('b', '#0x269c4'),
        0x269a8: ('strb', 'r4, [r1, #2]'),
        0x269ac: ('strb', 'r5, [r1, #3]'),
        0x269b0: ('mov', 'r2, #0xf9'),
        0x269b4: ('b', '#0x269c4'),
        0x269b8: ('strb', 'r4, [r1, #2]'),
        0x269bc: ('strb', 'r5, [r1, #3]'),
        0x269c0: ('mov', 'r2, #0xf8'),
        0x269c4: ('strb', 'r2, [r1, #4]'),
        0x269c8: ('b', '#0x26a64'),
        0x26a64: ('add', 'sp, sp, #0x18'),
        0x26a68: ('pop', '{r4, r5, r8, pc}'),
        0x2fe4cc: ('mov', 'r2, r0'),
        0x2fe4d0: ('mov', 'r0, #1'),
        0x2fe4d4: ('mov', 'pc, lr'),
        0x3509c0: ('mov', 'r1, sp'),
        0x3509c4: ('ldr', 'r0, [r2]'),
        0x3509c8: ('mov', 'pc, lr'),
        0x126dc0: ('add', 'r0, r7, #8'),
        0x126dc4: ('bl', '#0x18dbb0'),
        0x126dc8: ('str', 'r5, [r7, #4]'),
        0x126e64: ('ldr', 'r0, [sp]'),
        0x126e74: ('add', 'r1, r0, #8'),
        0x126e7c: ('bl', '#0x18dbb0'),
        0xaa61c: ('ldrb', 'r1, [r0, #2]'),
        0xaa620: ('subs', 'r1, r1, #1'),
        0xaa628: ('subs', 'r1, r1, #6'),
        0xaa630: ('subs', 'r1, r1, #5'),
        0xaa638: ('cmp', 'r1, #2'),
        0xaa640: ('bl', '#0xdca4'),
        0xdca4: ('ldrb', 'r1, [r0, #2]'),
        0xdca8: ('cmp', 'r1, #0xd'),
        0xdcac: ('ldrbeq', 'r1, [r0, #3]'),
        0xdcb0: ('cmpeq', 'r1, #8'),
        0xdcb4: ('bne', '#0xdcc8'),
        0xdcb8: ('ldrb', 'r0, [r0, #4]'),
        0xdcbc: ('cmp', 'r0, #0xda'),
        0xdcc0: ('beq', '#0x1df70'),
        0xdcc4: ('b', '#0x1df40'),
        0x1df24: ('bl', '#0x7fd2c'),
        0x1df44: ('bl', '#0x7fd2c'),
        0x7fd2c: ('sub', 'sp, sp, #0x20'),
        0x7fd30: ('mov', 'r2, #0x20'),
        0x7fd34: ('mov', 'pc, lr'),
        0x1df58: ('cmp', 'r4, #0'),
        0x1df5c: ('orrne', 'r0, r4, #0xcb00'),
        0x1df60: ('strhne', 'r0, [sp]'),
        0x1df64: ('movne', 'r0, sp'),
        0x1df68: ('blne', '#0x1dc18'),
        0x1dc20: ('ldrh', 'r0, [r4]'),
        0x1dc40: ('bl', '#0x1261c8'),
        0x1dc44: ('strh', 'r0, [sp, #2]'),
    }
    checked = []
    for address, expected in anchors.items():
        row = image.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        if address in (0x26a90, 0x26c6c):
            assert row['literal']['u32'] == '0xc14e1258', row
        if address == 0x26c48:
            assert row['literal']['u32'] == '0x005285bc', row
        checked.append(row)
    base = 0x26904
    mapping = []
    for selector in range(1, 21):
        value = image.read(base + selector - 1, 1)[0]
        mapping.append({'selector': selector, 'table_byte': value,
                        'destination': f'0x{0x26908 + 4 * value:08x}'})
    expected = {12: 0x26988, 13: 0x26998, 14: 0x269a8, 15: 0x269b8}
    for selector, destination in expected.items():
        assert int(mapping[selector - 1]['destination'], 16) == destination
    callback_refs = []
    for address in (0xc09b0b68, 0xc09b0b78, 0xc09b0b88, 0xc09b0b98):
        assert image.u32(address) == 0x25ce0
        callback_refs.append(image.span(address, 4))
    code_map = {12: 0xcb6d, 13: 0xcb71, 14: 0xcbf9, 15: 0xcbf8}
    result = {
        'method': 'SHA-256 checked trusted image, exact ARM anchors and jump-table bytes',
        'anchors': checked, 'anchor_count': len(checked),
        'switch_table': image.span(base, 20),
        'switch_mapping': mapping,
        'data_callback_refs': callback_refs,
        'conditional_raw_codes': {str(k): f'0x{v:04x}' for k, v in code_map.items()},
        'producer_byte5_to_queue_word': {'0x05': 12, '0x06': 13, '0x5d': 14, '0x5e': 15},
        'queue_handle_storage': '0xc14e1258',
        'limitations': [
            '0x25ce0 maps record byte +5 to queue word under 0x26c38 send gates; 0x26a6c receives from the handle at 0xc14e1258.',
            'Selector is the entry r0 of 0x268d4, transferred to r2 by 0x2fe4cc; caller obtains r0 from [sp] after queue receive.',
            'These four branches retain helper result r0=1 and therefore pass the caller nonzero gate.',
            'The source of the record passed to 0x25ce0 and whether its byte +5 denotes physical buttons are not known.',
            'Input packet type/subtype and raw code are not GPIO pin identities or GUI event codes.',
            'The target firmware and camera were never executed.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} ARM anchors and 20 switch entries')


if __name__ == '__main__':
    main()
