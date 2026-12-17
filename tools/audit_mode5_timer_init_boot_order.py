#!/usr/bin/env python3
"""Read-only static ordering of timer pointer binding before app entry."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


WINDOWS = {
    'handoff': (0x2088, 0x208c),
    'kernel_entry': (0x5304, 0x5314),
    'pre_kernel': (0x5320, 0x533c),
    'platform_setup': (0x232c, 0x235c),
    'timer_initializer': (0x54ec, 0x5508),
    'pointer_binding': (0x5aac, 0x5ac0),
    'task_create_start_dispatch': (0x198a40, 0x198a68),
    'initial_task': (0x52f0, 0x52fc),
    'application_setup_jump': (0x5380, 0x5384),
    'application_task_packet': (0x2388, 0x23c0),
    'application_task_start': (0x23c8, 0x23e4),
    'application_entry': (0xdbac, 0xdbbc),
}

ANCHORS = {
    0x2088: ('b', '#0x5304'),
    0x5308: ('bl', '#0x5320'),
    0x530c: ('ldr', 'r0, [pc, #8]'),
    0x5310: ('bl', '#0x198980'),
    0x5324: ('bl', '#0x232c'),
    0x5328: ('cmp', 'r0, #0'),
    0x5330: ('bl', '#0x4594'),
    0x233c: ('bl', '#0x5b0c'),
    0x2340: ('bl', '#0x54ec'),
    0x2344: ('bl', '#0x2924'),
    0x54f0: ('ldr', 'r4, [pc, #0x308]'),
    0x54fc: ('add', 'r5, r4, #0x30'),
    0x5500: ('mov', 'r0, r5'),
    0x5504: ('bl', '#0x5aac'),
    0x5aac: ('ldr', 'r3, [pc, #0x40]'),
    0x5abc: ('stm', 'r0, {r3, ip}'),
    0x198a40: ('mov', 'r0, r4'),
    0x198a44: ('bl', '#0x2eac'),
    0x198a54: ('bl', '#0x312c'),
    0x198a60: ('ldr', 'r0, [pc, #0xe4]'),
    0x198a64: ('b', '#0x198b50'),
    0x198b50: ('bx', 'r0'),
    0x52f4: ('bl', '#0x5340'),
    0x52f8: ('bl', '#0x5380'),
    0x5380: ('b', '#0x2388'),
    0x23a0: ('ldr', 'r2, [pc, #0x6c]'),
    0x23b4: ('stm', 'sp, {r0, r1, r2, r3, ip}'),
    0x23bc: ('bl', '#0x2eac'),
    0x23e0: ('bl', '#0x312c'),
    0xdbb4: ('bl', '#0x191b78'),
    0xdbb8: ('bl', '#0xf5508'),
}

LITERALS = {
    0x530c: '0x0043f914',
    0x54f0: '0xc14de43c',
    0x5aac: '0x22810000',
    0x198a60: '0x00004df4',
    0x23a0: '0x0000dbac',
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    windows = {name: image.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    rows[0x198b50] = image.disasm(0x198b50, 0x198b54)[0]
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    for address, value in LITERALS.items():
        assert rows[address]['literal']['u32'] == value
    initial_task = image.read(0x43f914, 20)
    assert struct.unpack('<5I', initial_task) == (0, 1, 0x52f0, 0x1e, 0x400)
    assert 0xc14de43c + 0x30 == 0xc14de46c
    assert 0x22810000 + 0x50 == 0x22810050
    literals = {}
    for value in (0xc14de438, 0xc14de43c, 0xc14de46c):
        pattern = struct.pack('<I', value)
        offsets = [BASES['text'] + off for off in range(0, len(image.blobs['text']) - 3, 4)
                   if image.blobs['text'][off:off+4] == pattern]
        literals[f'0x{value:08x}'] = [f'0x{x:08x}' for x in offsets]
    assert literals == {
        '0xc14de438': ['0x000057fc'],
        '0xc14de43c': ['0x00005800'],
        '0xc14de46c': [],
    }
    evidence = {
        'scope': 'normal static reset-to-app route, conditional on returns and task dispatch; no hardware execution',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_221_evidence_sha256': sha((Path(__file__).resolve().parents[1] / 'evidence/mode5-precopy-timer-alias-221-v3.json').read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'asserted_literal_count': len(LITERALS),
        'windows': windows,
        'dispatch_instruction': rows[0x198b50],
        'initial_task_packet': image.span(0x43f914, 20),
        'exact_aligned_text_literals': literals,
        'ordered_chain': [
            '2088 -> 5304', '5308 -> 5320', '5324 -> 232c',
            '2340 -> 54ec', '5504 -> 5aac',
            'normal return to 530c -> 198980',
            '198a44 create and 198a54 start task whose descriptor entry is 52f0',
            '198a60/64 -> 198b50 -> 4df4 dispatch',
            '52f8 -> 5380 -> 2388',
            '23a0 loads dbac; 23bc creates and 23e0 starts app task',
            'dbb4 -> 191b78; dbb8 -> f5508',
        ],
        'binding': '[c14de46c]=0x22810000 at 5abc under normal 54ec return',
        'unproved': [
            'No complete intervening writer census for [c14de46c] between 5abc and dbb4.',
            'No assertion about alternate direct entry into dbac or dynamic task mutation.',
            'Static task dispatch edges are inferred from descriptor and scheduler code; no camera run.',
            'No proof of shadow 5ffe01cc source, NVRAM persistence or mode-5 selection.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'binding_order': 'before_app_on_normal_reset_route',
                      'intervening_writers': 'not_exhausted'}))


if __name__ == '__main__':
    main()
