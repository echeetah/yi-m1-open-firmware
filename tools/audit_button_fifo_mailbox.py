#!/usr/bin/env python3
"""Static, bounded trace from a compacting four-byte FIFO into the input mailbox."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image


def main():
    out = Path(sys.argv[1])
    image = Image()
    anchors = {
        0x2f6b60: ('push', '{r1, r4, r8, lr}'),
        0x2f6b68: ('bl', '#0x309e70'),
        0x309e70: ('mov', 'r2, #0'),
        0x309e74: ('str', 'r2, [sp]'),
        0x309e78: ('mov', 'pc, lr'),
        0x2f6b6c: ('ldr', 'r3, [pc, #-0x48c]'),
        0x2f6b70: ('ldr', 'ip, [pc, #0x39c]'),
        0x2f6b74: ('subs', 'r0, r0, #0x65'),
        0x2f6b78: ('bhs', '#0x2f6bd0'),
        0x2f6bd0: ('cmp', 'r0, #0xc'),
        0x2f6bd4: ('bhi', '#0x2f6d88'),
        0x2f6bd8: ('add', 'r8, pc, #4'),
        0x2f6bdc: ('ldrb', 'r8, [r8, r0]'),
        0x2f6be0: ('add', 'pc, pc, r8, lsl #2'),
        0x2f6c7c: ('str', 'r2, [sp]'),
        0x2f6d70: ('add', 'r2, ip, #2'),
        0x2f6d74: ('b', '#0x2f6c7c'),
        0x2f6d78: ('add', 'r2, ip, #1'),
        0x2f6d7c: ('b', '#0x2f6c7c'),
        0x2f6d8c: ('cmp', 'r2, #0'),
        0x2f6d94: ('ldrbne', 'r0, [sp, #3]'),
        0x2f6d98: ('ldrbne', 'r3, [sp]'),
        0x2f6d9c: ('ldrbne', 'r2, [sp, #1]'),
        0x2f6da0: ('ldrbne', 'r1, [sp, #2]'),
        0x2f6da8: ('blne', '#0x2f6070'),
        0x2f6070: ('push', '{r4, r5, r6, lr}'),
        0x2f6074: ('ldr', 'r6, [pc, #0x5f4]'),
        0x2f607c: ('ldr', 'r4, [r6]'),
        0x2f6100: ('ldrb', 'r5, [r4, #0x10e]'),
        0x2f6104: ('cmp', 'r5, #0x40'),
        0x2f6108: ('addlo', 'ip, r4, r5, lsl #2'),
        0x2f610c: ('strblo', 'r1, [ip, #0xf]'),
        0x2f6110: ('strblo', 'r2, [ip, #0x10]'),
        0x2f6114: ('strblo', 'r3, [ip, #0x11]'),
        0x2f6118: ('strblo', 'r0, [ip, #0xe]'),
        0x2f611c: ('addlo', 'r0, r5, #1'),
        0x2f6120: ('strblo', 'r0, [r4, #0x10e]'),
        0x2f6124: ('movlo', 'r0, #1'),
        0x2f6894: ('push', '{r4, r5, lr}'),
        0x2f6898: ('ldr', 'r5, [pc, #-0x230]'),
        0x2f689c: ('ldr', 'r4, [r5]'),
        0x2f68a4: ('ldrb', 'r0, [r4, #0x10e]'),
        0x2f68a8: ('cmp', 'r0, #0'),
        0x2f68b0: ('popeq', '{r4, r5, pc}'),
        0x2f68b4: ('ldrb', 'r0, [r4, #0xe]'),
        0x2f68b8: ('strb', 'r0, [ip]'),
        0x2f68c0: ('ldrb', 'r0, [r0, #0xf]'),
        0x2f68c4: ('strb', 'r0, [r1]'),
        0x2f68cc: ('ldrb', 'r0, [r0, #0x10]'),
        0x2f68d0: ('strb', 'r0, [r2]'),
        0x2f68d8: ('ldrb', 'r0, [r0, #0x11]'),
        0x2f68dc: ('strb', 'r0, [r3]'),
        0x2f68e4: ('ldrb', 'r0, [r4, #0x10e]'),
        0x2f68ec: ('strb', 'r0, [r4, #0x10e]'),
        0x2f6904: ('strblt', 'r3, [r1, #0xe]'),
        0x2f690c: ('strblt', 'r3, [r1, #0xf]'),
        0x2f6914: ('strblt', 'r3, [r1, #0x10]'),
        0x2f691c: ('strblt', 'r3, [r1, #0x11]'),
        0x2f6928: ('b', '#0x24c4c'),
        0x24c4c: ('mov', 'r0, #1'),
        0x2f692c: ('push', '{r0, r1, r2, r4, r5, lr}'),
        0x2f6930: ('ldr', 'r5, [pc, #-0x2c8]'),
        0x2f6938: ('ldrb', 'r0, [r0, #1]'),
        0x2f693c: ('cmp', 'r0, #0'),
        0x2f6944: ('cmp', 'r0, #2'),
        0x2f6968: ('ldr', 'r4, [pc, #0x590]'),
        0x2f696c: ('add', 'r3, r4, #9'),
        0x2f6970: ('add', 'r2, r4, #8'),
        0x2f6974: ('add', 'r1, r4, #7'),
        0x2f6978: ('add', 'r0, r4, #6'),
        0x2f697c: ('bl', '#0x2f6894'),
        0x2f6980: ('cmp', 'r0, #0'),
        0x2f6984: ('bne', '#0x2f69b0'),
        0x2f6998: ('mov', 'r0, #1'),
        0x2f699c: ('strb', 'r0, [r4, #6]'),
        0x2f69a0: ('mov', 'r0, #0xf'),
        0x2f69a4: ('strb', 'r0, [r4, #7]'),
        0x2f69ac: ('strh', 'r0, [r4, #8]'),
        0x2f69b0: ('mov', 'r0, #0x104'),
        0x2f69b4: ('ldr', 'r2, [pc, #0x540]'),
        0x2f69b8: ('strh', 'r0, [r4, #4]'),
        0x2f69bc: ('bl', '#0x11b9f0'),
        0x2f69c0: ('bl', '#0x199894'),
        0x11b9f0: ('ldr', 'r0, [r2]'),
        0x11b9f4: ('mov', 'r1, r4'),
        0x25fe8: ('ldr', 'r2, [pc, #0x67c]'),
        0x25fec: ('bl', '#0x3502ec'),
        0x25ff0: ('bl', '#0x1999c4'),
        0x26020: ('ldrsb', 'r0, [r0, #9]'),
        0x26028: ('strb', 'r0, [sp, #0xd9]'),
        0xaa914: ('bl', '#0x356960'),
        0x356960: ('mov', 'r5, r0'),
        0x356964: ('add', 'r0, sp, #0x1c'),
        0xaa94c: ('mov', 'r2, #0x1c'),
        0xaa950: ('bl', '#0x1902d0'),
        0x3cf1ec: ('add', 'r1, sp, #0x1c'),
        0x3cf1f0: ('mov', 'r0, r5'),
        0xaa964: ('bl', '#0x1902d0'),
        0x1902dc: ('ldrb', 'r0, [ip], #1'),
        0x1902e0: ('ldrb', 'r3, [r1], #1'),
        0xaa974: ('ldrb', 'r0, [r5, #5]'),
        0xaa97c: ('bl', '#0x6f120'),
        0x6f120: ('cmp', 'r0, r1'),
        0xaa984: ('bleq', '#0xa3d94'),
        0xaa98c: ('b', '#0xa3460'),
    }
    checked = []
    for address, expected in anchors.items():
        row = image.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        if address in (0x2f6074, 0x2f6898):
            assert row['literal']['u32'] == '0xc14616d4', row
        if address in (0x2f69b4, 0x25fe8):
            assert row['literal']['u32'] == '0xc140e780', row
        if address == 0x2f6968:
            assert row['literal']['u32'] == '0xc159c718', row
        if address == 0x2f6b70:
            assert row['literal']['u32'] == '0x02018004', row
        if address == 0x2f6b6c:
            assert row['literal']['u32'] == '0x02010001', row
        checked.append(row)

    key_table = image.span(0x2f6be4, 13)
    key_switch = []
    for code in range(0x65, 0x72):
        value = image.read(0x2f6be4 + code - 0x65, 1)[0]
        key_switch.append({'input': code, 'table_byte': value,
                           'destination': f'0x{0x2f6be8 + 4*value:08x}'})
    assert key_switch[0x6f - 0x65]['destination'] == '0x002f6d70'
    assert key_switch[0x70 - 0x65]['destination'] == '0x002f6d78'
    key_base = image.u32(0x2f6f14)
    assert key_base == 0x02018004
    words = {0x6f: key_base + 2, 0x70: key_base + 1}
    assert {code: word.to_bytes(4, 'big').hex() for code, word in words.items()} == {
        0x6f: '02018006', 0x70: '02018005'}

    callers = image.branch_candidates([0x2f6070])['0x002f6070']
    assert len(callers) == 15
    assert any(row['vma'] == '0x002f6da8' for row in callers)
    assert any(row['vma'] == '0x002f9b10' for row in callers)

    literal_targets = {0xc140e780: [], 0xc14616d4: []}
    blob = image.blobs['text']
    for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        if word in literal_targets:
            literal_targets[word].append(f'0x{BASES["text"] + index*4:08x}')
    assert len(literal_targets[0xc140e780]) == 7
    assert len(literal_targets[0xc14616d4]) == 8

    local = image.disasm(0xaa90c, 0xaa990)
    direct_input_stores = [row for row in local if row['mnemonic'].startswith('str')
                           and '[r5' in row['operands']]
    assert direct_input_stores == []
    # Calibrate the store test on a known positive write from the FIFO producer.
    assert any(row['vma'] == '0x002f6118' and row['mnemonic'].startswith('str')
               for row in checked)
    result = {
        'method': 'SHA-256 checked trusted image; exact ARM anchors; calibrated direct call/literal/store scans',
        'anchor_count': len(checked), 'anchors': checked,
        'key_switch_table': key_table, 'key_switch_mapping': key_switch,
        'conditional_key_words': {f'0x{code:02x}': f'0x{word:08x}'
                                  for code, word in words.items()},
        'fifo_direct_callers': callers,
        'aligned_literal_occurrences': {f'0x{k:08x}': v for k, v in literal_targets.items()},
        'aa90c_local_window': local,
        'aa90c_direct_input_stores': direct_input_stores,
        'conditional_byte_flow': 'r0,r1,r2,r3 -> compacting FIFO slot +0xe..+0x11 -> c159c718+6..+9 -> mailbox c140e780 -> input[+2..+5]',
        'limitations': [
            'Successful FIFO enqueue, dequeue, mailbox send/receive and GUI gates are conditional.',
            'No direct [r5] store in 0xaa90c does not rule out aliased or transitive side effects.',
            'Literal and direct-call censuses cannot rule out indirect or computed producers.',
            'Physical register, key identity and camera observation remain unresolved.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} ARM anchors, {len(callers)} FIFO callers, two literal targets')


if __name__ == '__main__':
    main()
