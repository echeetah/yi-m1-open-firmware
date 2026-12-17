#!/usr/bin/env python3
"""Bounded static check of the input callback table and its queue frontier."""
import json
import sys
from pathlib import Path

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    image = Image()
    anchors = {
        0x25fe8: ('ldr', 'r2, [pc, #0x67c]'),
        0x2fda08: ('add', 'r0, sp, #0x34'),
        0x2fda0c: ('bl', '#0x19971c'),
        0x2fda10: ('ldr', 'r1, [pc, #0x2e4]'),
        0x2fda14: ('str', 'r0, [r1]'),
        0x25fec: ('bl', '#0x3502ec'),
        0x25ff0: ('bl', '#0x1999c4'),
        0x1999e4: ('mov', 'r7, r1'),
        0x199a88: ('ldr', 'r0, [r4, #0x14]'),
        0x199a90: ('strne', 'r0, [r7]'),
        0x199b10: ('ldr', 'r0, [sp]'),
        0x25ff4: ('cmp', 'r0, #0'),
        0x25ff8: ('bne', '#0x2620c'),
        0x25ffc: ('ldr', 'r0, [sp]'),
        0x26000: ('ldrsb', 'r1, [r0, #4]'),
        0x26004: ('strh', 'r1, [sp, #0xd4]'),
        0x26008: ('ldrsb', 'r1, [r0, #6]'),
        0x2600c: ('strb', 'r1, [sp, #0xd6]'),
        0x26010: ('ldrsb', 'r1, [r0, #7]'),
        0x26014: ('strb', 'r1, [sp, #0xd7]'),
        0x26018: ('ldrsb', 'r1, [r0, #8]'),
        0x2601c: ('strb', 'r1, [sp, #0xd8]'),
        0x26020: ('ldrsb', 'r0, [r0, #9]'),
        0x26028: ('strb', 'r0, [sp, #0xd9]'),
        0x2602c: ('bl', '#0x30ab50'),
        0x26030: ('bne', '#0x26048'),
        0x26040: ('bl', '#0x25d98'),
        0x26044: ('b', '#0x261d8'),
        0x26048: ('add', 'r0, sp, #0xd4'),
        0x2604c: ('bl', '#0xaa90c'),
        0x26088: ('cmp', 'r0, #2'),
        0x2608c: ('bne', '#0x260b0'),
        0x260bc: ('add', 'r1, sp, #0xd4'),
        0x260c0: ('add', 'r0, sp, #0xb8'),
        0x260c4: ('bl', '#0x25efc'),
        0xf6c50: ('mov', 'r0, sp'),
        0xf6c54: ('mov', 'r5, r1'),
        0xf6c58: ('mov', 'pc, lr'),
        0x25efc: ('push', '{r4, r5, r6, lr}'),
        0x25f04: ('mov', 'r6, r0'),
        0x25f10: ('ldr', 'r4, [pc, #0x750]'),
        0x25f14: ('bl', '#0x11053c'),
        0x25f18: ('bl', '#0x33f78'),
        0x25f1c: ('streq', 'r0, [sp]'),
        0x25f20: ('beq', '#0x25fc4'),
        0x25f24: ('mov', 'r0, r5'),
        0x25f28: ('bl', '#0xa3488'),
        0x25f2c: ('mov', 'r0, r5'),
        0x25f30: ('bl', '#0x25e98'),
        0x25f34: ('b', '#0x25f84'),
        0x25f38: ('ldrb', 'r1, [r5, #2]'),
        0x25f3c: ('ldrb', 'r2, [r4]'),
        0x25f40: ('cmp', 'r1, r2'),
        0x25f44: ('ldrbeq', 'r1, [r5, #3]'),
        0x25f48: ('ldrbeq', 'r2, [r4, #1]'),
        0x25f4c: ('cmpeq', 'r1, r2'),
        0x25f50: ('bne', '#0x25f80'),
        0x25f54: ('ldrb', 'r2, [r5, #4]'),
        0x25f58: ('ldrb', 'r1, [r4, #2]'),
        0x25f5c: ('cmp', 'r2, r1'),
        0x25f60: ('beq', '#0x25f70'),
        0x25f64: ('cmp', 'r0, #0'),
        0x25f68: ('orreq', 'r1, r1, #0x40'),
        0x25f6c: ('cmpeq', 'r2, r1'),
        0x25f70: ('ldrbeq', 'r1, [r5, #5]'),
        0x25f74: ('ldrbeq', 'r2, [r4, #3]'),
        0x25f78: ('cmpeq', 'r1, r2'),
        0x25f7c: ('beq', '#0x25f94'),
        0x25f80: ('add', 'r4, r4, #0x10'),
        0x25f84: ('ldr', 'r1, [r4, #4]'),
        0x25f88: ('cmn', 'r1, #1'),
        0x25f8c: ('bne', '#0x25f38'),
        0x25f94: ('ldr', 'r2, [r4, #8]'),
        0x25f98: ('cmp', 'r2, #0'),
        0x25f9c: ('beq', '#0x25fb0'),
        0x25fb0: ('ldr', 'r0, [r4, #4]'),
        0x25fb4: ('ldr', 'r1, [r4, #0xc]'),
        0x25fb8: ('str', 'r0, [sp]'),
        0x25fbc: ('bl', '#0x266f4'),
        0x25fc0: ('blxne', 'r1'),
        0x266f4: ('cmp', 'r1, #0'),
        0x266f8: ('movne', 'r0, r5'),
        0x266fc: ('mov', 'pc, lr'),
        0x25cf8: ('ldrb', 'r1, [r4, #5]'),
        0x25cfc: ('subs', 'r1, r1, #5'),
        0x25d00: ('moveq', 'r0, #0xc'),
        0x25d08: ('subs', 'r1, r1, #1'),
        0x25d0c: ('moveq', 'r0, #0xd'),
        0x25d14: ('subs', 'r1, r1, #0x57'),
        0x25d18: ('moveq', 'r0, #0xe'),
        0x25d20: ('cmp', 'r1, #1'),
        0x25d24: ('moveq', 'r0, #0xf'),
        0x25d28: ('bleq', '#0x26c38'),
        0x26b54: ('ldr', 'r5, [pc, #0x24c]'),
        0x26b58: ('bl', '#0x5818'),
        0x26b5c: ('bne', '#0x26b78'),
        0x26b60: ('mov', 'r1, #0x20c'),
        0x26b64: ('mov', 'r0, #0xc8'),
        0x26b68: ('bl', '#0x126c64'),
        0x26b6c: ('bl', '#0x26e40'),
        0x26e40: ('str', 'r0, [r5]'),
        0x26e44: ('cmp', 'r0, #0'),
        0x5818: ('ldr', 'r0, [r5]'),
        0x581c: ('cmp', 'r0, #0'),
        0x3502ec: ('mov', 'ip, lr'),
        0x3502f0: ('mov', 'r1, sp'),
        0x3502f4: ('bl', '#0x33f94'),
        0x33f94: ('ldr', 'r0, [r2]'),
        0x33f98: ('mov', 'r2, #0'),
    }
    checked = []
    for address, expected in anchors.items():
        row = image.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        if address == 0x25f10:
            assert row['literal']['u32'] == '0xc09b08bc', row
        if address == 0x25fe8:
            assert row['literal']['u32'] == '0xc140e780', row
        if address == 0x2fda10:
            assert row['literal']['u32'] == '0xc140e780', row
        if address == 0x26b54:
            assert row['literal']['u32'] == '0xc14e1258', row
        checked.append(row)

    base = 0xc09b08bc
    records = []
    for index in range(128):
        address = base + index * 16
        key, value, pre_callback, callback = (image.u32(address + i) for i in (0, 4, 8, 12))
        records.append({'index': index, 'address': f'0x{address:08x}',
                        'key_bytes': image.read(address, 4).hex(),
                        'value': f'0x{value:08x}',
                        'pre_callback': f'0x{pre_callback:08x}',
                        'callback': f'0x{callback:08x}'})
        if value == 0xffffffff:
            break
    assert len(records) == 63 and records[-1]['index'] == 62
    selected = [row for row in records if row['callback'] == '0x00025ce0']
    assert [row['index'] for row in selected] == [42, 43, 44, 45]
    assert [row['key_bytes'] for row in selected] == [
        '02018005', '02018006', '0201805d', '0201805e']
    assert all(row['value'] == '0x00000000' and row['pre_callback'] == '0x00000000'
               for row in selected)
    branches = image.branch_candidates([0x25ce0, 0x25efc])
    assert branches['0x00025ce0'] == []
    assert any(row['vma'] == '0x000260c4' for row in branches['0x00025efc'])

    result = {
        'method': 'SHA-256 checked trusted image; exact ARM anchors; bounded 16-byte table walk to sentinel',
        'anchor_count': len(checked), 'anchors': checked,
        'table_base': f'0x{base:08x}', 'table_records': records,
        'selected_records': selected,
        'direct_branch_calibration': branches,
        'conditional_input_source': 'message pointer from queue handle storage 0xc140e780; message bytes +6..+9 become record bytes +2..+5',
        'limitations': [
            'Queue receive, gate 0x30ab50, event match, and callback call must all succeed.',
            '0xaa90c runs between record construction and table matching; transitive mutation was not excluded.',
            'Message producer and physical pin/button mapping are not established.',
            'No target firmware or camera code was executed.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f"checked {len(checked)} ARM anchors, {len(records)} table records, {len(selected)} callbacks")


if __name__ == '__main__':
    main()
