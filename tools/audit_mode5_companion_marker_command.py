#!/usr/bin/env python3
"""Verify the companion marker's internal command and early guard effect."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x115e94, 'ldrb', 'r0, [r6, #3]'),
    (0x115eb0, 'str', 'r1, [sp]'),
    (0x115eb4, 'mov', 'r0, r5'),
    (0x115eb8, 'bl', '#0x10aa7c'),
    (0x10aa7c, 'push', '{r4, r5, r6, lr}'),
    (0x10aa84, 'bl', '#0x3cdc3c'),
    (0x10aa88, 'bl', '#0x105b30'),
    (0x10aa8c, 'subs', 'r6, r6, #0xff'),
    (0x10aa90, 'bhs', '#0x10aab8'),
    (0x10aa94, 'adds', 'r6, r6, #0xff'),
    (0x10aa98, 'ldr', 'r0, [pc, #0xe04]'),
    (0x10aaa0, 'add', 'r0, r0, #0x9e'),
    (0x10aaa4, 'mov', 'r1, #0x4e'),
    (0x10aaa8, 'bl', '#0x18e764'),
    (0x10aaac, 'ldr', 'r1, [pc, #0xdf4]'),
    (0x10aab0, 'add', 'r0, r0, r1'),
    (0x10aab4, 'mov', 'pc, r0'),
    (0x10ada0, 'mov', 'r0, r5'),
    (0x10ada4, 'bl', '#0x106938'),
    (0x3cdc3c, 'mov', 'r5, r1'),
    (0x3cdc40, 'mov', 'r6, r0'),
    (0x105b30, 'mov', 'r0, #1'),
    (0x105b34, 'b', '#0x10d75c'),
    (0x10d75c, 'cmp', 'r0, #1'),
    (0x10d764, 'b', '#0xee75c'),
    (0xee75c, 'movne', 'r0, #0'),
    (0xee760, 'b', '#0x1a414'),
    (0x1a414, 'strb', 'r0, [r1]'),
    (0x1a418, 'bx', 'lr'),
    (0x106938, 'str', 'lr, [sp, #-4]!'),
    (0x10693c, 'ldr', 'r1, [pc, #0x1c0]'),
    (0x106940, 'cmp', 'r0, #1'),
    (0x106944, 'mvnne', 'r1, #0'),
    (0x106948, 'cmpne', 'r0, #0'),
    (0x10694c, 'ldreq', 'r0, [pc, #-0x264]'),
    (0x106950, 'streq', 'r1, [r0, #0x1d0]'),
    (0x106954, 'bleq', '#0xf4b6c'),
    (0xf4b70, 'ldr', 'r1, [pc, #0x120]'),
    (0xf4b98, 'cmp', 'r3, ip'),
    (0xf4ba0, 'bl', '#0x1660c'),
    (0xf4ba4, 'mov', 'r0, #0x80000001'),
    (0xf4ba8, 'b', '#0x3c740'),
    (0xb1730, 'ldr', 'r1, [pc, #0x6d0]'),
    (0xb1734, 'bl', '#0xb1fe8'),
    (0xb1738, 'ldrne', 'r2, [pc, #0x68c]'),
    (0xb173c, 'ldrne', 'r1, [pc, #0x68c]'),
    (0xb1740, 'ldrne', 'r0, [r2, #0x1d0]'),
    (0xb1748, 'cmpne', 'r0, r1'),
    (0xb1754, 'strbeq', 'r6, [r1, #0xc]'),
    (0xb175c, 'popeq', '{r4, r5, r6, pc}'),
    (0xb1fec, 'ldrb', 'r0, [r1]'),
    (0x30fa6c, 'mov', 'r4, #0'),
    (0x30fa70, 'cmp', 'r0, #1'),
    (0x3fd7a8, 'mvneq', 'r0, #0'),
    (0x3fd7ac, 'streq', 'r0, [r2, #0x1d0]'),
]


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for address, mnemonic, operands in ANCHORS:
        row = image.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        rows.append(row)
    by_pc = {int(row['vma'], 16): row for row in rows}
    literals = {
        0x10aa98: 0x54bad4, 0x10aaac: 0x10aab8,
        0x10693c: 0x554f4646, 0x10694c: 0xc14038e4,
        0xf4b70: 0xc14038e4,
        0xb1730: 0xc14c7d21, 0xb1738: 0xc14038e4,
        0xb173c: 0x554f4646,
    }
    for address, value in literals.items():
        assert int(by_pc[address]['literal']['u32'], 16) == value
    table_base = 0x54bad4
    count = 0x4e
    key_base = table_base + 0x9e
    keys = image.read(key_base, count)
    assert list(keys).count(0xa5) == 1
    index = list(keys).index(0xa5)
    assert index == 55
    displacement_address = key_base - 4 - index*2
    displacement = int.from_bytes(image.read(displacement_address, 2), 'little')
    assert displacement == 0x2e8
    target = 0x10aab8 + displacement
    assert target == 0x10ada0
    setter_direct = image.branch_candidates([0x106938])['0x00106938']
    assert [x['vma'] for x in setter_direct] == ['0x0010ada4']
    dispatch_direct = image.branch_candidates([0x10aa7c])['0x0010aa7c']
    assert [x['vma'] for x in dispatch_direct] == ['0x00115eb8']
    cases = {
        'argument_1': {'marker_word': '0x554f4646', 'conditional_save_call': True},
        'argument_0': {'marker_word': '0xffffffff', 'conditional_save_call': True},
        'argument_other': {'marker_write': False, 'conditional_save_call': False},
    }
    evidence = {
        'scope': 'internal key 0xa5 dispatch to marker setter, exact A32 instructions and table bytes; conditional storage-request route',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'key_table': {'base': f'0x{table_base:08x}', 'key_base': f'0x{key_base:08x}',
                      'count': count, 'key': '0xa5', 'index': index,
                      'displacement_address': f'0x{displacement_address:08x}',
                      'displacement': f'0x{displacement:04x}', 'target': f'0x{target:08x}'},
        'setter_cases': cases,
        'direct_caller_of_setter': [image.disasm(int(x['vma'], 16), int(x['vma'], 16)+4)[0] for x in setter_direct],
        'direct_caller_of_dispatch': [image.disasm(int(x['vma'], 16), int(x['vma'], 16)+4)[0] for x in dispatch_direct],
        'guard_window': image.disasm(0xb172c, 0xb1760),
        'setter_window': image.disasm(0x106938, 0x106960),
        'save_comparison_window': image.disasm(0xf4b6c, 0xf4bac),
        'limits': [
            'Internal command key 0xa5 is not proven externally reachable or usable without touch.',
            'The save call is conditional on comparing RAM structure and shadow and does not prove a successful NAND commit.',
            'This writes the companion marker at +0x1d0, not preference byte +0x1cc.',
            'Actual boot values of marker, status byte, shadow preference and USB MMIO are unknown.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'key': '0xa5',
                      'marker_values': ['0x554f4646', '0xffffffff']}))


if __name__ == '__main__':
    main()
