#!/usr/bin/env python3
"""Bounded offline audit of c159c30c and USB mask initialization."""

import json
import struct
from pathlib import Path

from trusted_image import BASES, Image


def main():
    image = Image()
    windows = {
        'boot_order': image.disasm(0xdbac, 0xdbcc) + image.disasm(0xdc1c, 0xdc58),
        'config_args': image.disasm(0xdd10, 0xdd38),
        'config_writer': image.disasm(0x2ebfa0, 0x2ec020),
        'controller_check': image.disasm(0x2ec914, 0x2ec948),
        'registration_call': image.disasm(0xdfa00, 0xdfa38),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0xdbb8: ('bl', '#0xf5508'),
        0xdc24: ('bl', '#0xdd10'),
        0xdc4c: ('bl', '#0xdfa00'),
        0xdd14: ('mov', 'r4, #1'),
        0xdd18: ('mov', 'ip, #2'),
        0xdd1c: ('mov', 'lr, #0'),
        0xdd20: ('stm', 'sp, {r4, ip, lr}'),
        0xdd24: ('mov', 'r0, sp'),
        0xdd28: ('bl', '#0x2ebfa0'),
        0x2ebfb8: ('ldr', 'r0, [r5]'),
        0x2ebfc0: ('str', 'r0, [r1]'),
        0x2ebfc8: ('ldr', 'r0, [r5, #4]'),
        0x2ebfcc: ('str', 'r0, [r1]'),
        0x2ebfd0: ('ldr', 'r0, [r5, #8]'),
        0x2ebfd4: ('rsbs', 'r0, r0, #1'),
        0x2ebfdc: ('movlo', 'r0, #0'),
        0x2ebfe0: ('str', 'r0, [r5]'),
        0xdfa34: ('bl', '#0xdd2fc'),
        0x2ec920: ('cmp', 'r0, #1'),
        0x2ec928: ('ldr', 'r1, [pc, #0xbc0]'),
        0x2ec934: ('ldr', 'r0, [r1]'),
        0x2ec938: ('tst', 'r0, r2'),
        0x2ec93c: ('beq', '#0x2ec980'),
    }
    for address, wanted in expected.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(address), row, wanted)
    for address, value in {
        0x2ebfbc: 0xc09df968,
        0x2ebfc4: 0xc09df964,
        0x2ebfd8: 0xc159c30c,
        0x2ec918: 0xc159c30c,
        0x2ec928: 0x22000314,
        0x2ec930: 0xc09df964,
    }.items():
        assert rows[address]['literal']['u32'] == f'0x{value:08x}'
    blob = image.blobs['text']
    base = BASES['text']
    slots = [base + offset for offset in range(0, len(blob) - 3, 4)
             if struct.unpack_from('<I', blob, offset)[0] == 0xc159c30c]
    assert slots == [0x2ec524, 0x2ed4ec]
    callers = image.branch_candidates([0x2ebfa0, 0xdd10])
    assert [row['vma'] for row in callers['0x002ebfa0']] == ['0x0000dd28']
    assert [row['vma'] for row in callers['0x0000dd10']] == ['0x0000dc24']
    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-controller-status-init-187.json'
    record = {
        'scope': 'direct sequential boot path and exact literal writer; indirect writers and runtime preemption excluded',
        'section_sha256': {item['name']: item['output_sha256'] for item in image.manifest['sections']},
        'windows': windows, 'asserted_instruction_count': len(expected),
        'status_literal_slots': [image.span(slot, 4) for slot in slots],
        'direct_callers': callers,
        'derived_after_dd10_if_callees_return': {
            'c09df968': 1, 'c09df964_mask': 2, 'c159c30c': 1,
            'next_direct_boot_call_to_dd2fc': '0xdc4c -> 0xdfa00 -> 0xdfa34',
        },
    }
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'asserted_instructions': len(expected)}))


if __name__ == '__main__':
    main()
