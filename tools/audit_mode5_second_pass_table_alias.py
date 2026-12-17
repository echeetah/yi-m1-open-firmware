#!/usr/bin/env python3
"""Read-only proof of the computed table-store address in a2c48."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xa2c48: ('str', 'lr, [sp, #-4]!'),
    0xa2c4c: ('bl', '#0x3fd6d4'),
    0x3fd6d8: ('mov', 'r2, #0x1c'),
    0xa2c50: ('ldr', 'r1, [pc, #0xa5c]'),
    0xa2c54: ('mov', 'r0, sp'),
    0xa2c58: ('bl', '#0x18dbb0'),
    0xa2c5c: ('ldr', 'r0, [pc, #0xa54]'),
    0xa2c60: ('bl', '#0x3b4590'),
    0x3b4590: ('str', 'r0, [sp]'),
    0x3b4594: ('mov', 'r0, sp'),
    0xa2c64: ('bl', '#0xa299c'),
    0xa29b8: ('mov', 'sl, r0'),
    0xa2b04: ('strb', 'r1, [sl, #4]'),
    0xa2b14: ('strb', 'r1, [sl, #5]'),
    0xa2b20: ('strb', 'r0, [sl, #6]'),
    0xa2b64: ('strb', 'r0, [sl, #7]'),
    0xa2b94: ('pop', '{r0, r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    0xa2c68: ('mov', 'r0, #0xa0'),
    0xa2c6c: ('bl', '#0x14a070'),
    0x14a070: ('strb', 'r0, [sp, #2]'),
    0x14a074: ('mov', 'r0, sp'),
    0xa2c70: ('bl', '#0xa2b98'),
    0xa2ba4: ('ldrb', 'r2, [r4, #2]'),
    0xa2ba8: ('bl', '#0xf5f8c'),
    0xf5f8c: ('add', 'r0, r0, #0x12'),
    0xf5f90: ('mov', 'r1, #8'),
    0xa2bac: ('bl', '#0x18e764'),
    0x18e77c: ('ldrb', 'r4, [r0, r3]'),
    0x18e78c: ('lsleq', 'r1, r3, #1'),
    0x18e790: ('addeq', 'r1, r1, #4'),
    0x18e794: ('subeq', 'r0, r0, r1'),
    0x18e798: ('ldrheq', 'r0, [r0]'),
    0xa2bb0: ('ldr', 'r1, [pc, #0xaf4]'),
    0xa2bb4: ('add', 'r0, r0, r1'),
    0xa2bb8: ('mov', 'pc, r0'),
    0xa2bf4: ('mov', 'r1, #7'),
    0xa2bf8: ('b', '#0xa2c00'),
    0xa2c00: ('ldrb', 'r0, [r4, #3]'),
    0xa2c04: ('cmp', 'r0, #0xff'),
    0xa2c08: ('beq', '#0xa2c44'),
    0xa2c2c: ('ldr', 'r3, [pc, #0xa7c]'),
    0xa2c30: ('add', 'r1, r0, r1, lsl #4'),
    0xa2c3c: ('strne', 'r2, [r3, r1, lsl #2]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = {}
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row, expected)
        rows[f'0x{addr:08x}'] = row
    assert rows['0x000a2c50']['literal']['u32'] == '0x00530128'
    assert rows['0x000a2c5c']['literal']['u32'] == '0x000a0004'
    assert rows['0x000a2bb0']['literal']['u32'] == '0x000a2bbc'
    assert rows['0x000a2c2c']['literal']['u32'] == '0xc09b46a0'
    assert im.read(0x00530128, 0x1c) == bytes(0x1c)

    body = im.disasm(0xa299c, 0xa2b98)
    sl_stores = [row['vma'] for row in body
                 if row['mnemonic'].startswith('str') and '[sl,' in row['operands']]
    assert sl_stores == ['0x000a2b04', '0x000a2b14', '0x000a2b20', '0x000a2b64']
    source_word = 0x000a0004
    assert (source_word >> 24) == 0  # packet[3] after 3b4590
    keys = im.read(0x0053011e, 8)
    assert keys == bytes.fromhex('01080b10204050a0')
    key_index = keys.index(0xa0)
    low, high, search_steps = -1, 8, []
    while True:
        middle = (high + low) >> 1
        search_steps.append({'index': middle, 'value': keys[middle]})
        if 0xa0 == keys[middle]:
            break
        if 0xa0 > keys[middle]:
            low = middle
        else:
            high = middle
        assert low + 1 < high
    assert [step['index'] for step in search_steps] == [3, 5, 6, 7]
    displacement = struct.unpack('<H', im.read(0x0053011e - (2 * key_index + 4), 2))[0]
    assert key_index == 7 and displacement == 0x38
    case_pc = 0xa2bbc + displacement
    assert case_pc == 0xa2bf4
    table_index = 0 + (7 << 4)
    store_target = 0xc09b46a0 + (table_index << 2)
    assert store_target == 0xc09b4860
    assert store_target != 0xc09b4bbc

    evidence = {
        'scope': 'a2c48 normal synchronous path with ABI-conforming callees and intact stack',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'zero_template': im.span(0x00530128, 0x1c),
        'source_word': {'value': '0x000a0004', 'packet_byte_3': 0},
        'a299c_stores_through_sl': sl_stores,
        'lookup_keys': im.span(0x0053011e, 8),
        'binary_search_steps': search_steps,
        'lookup_key_index': key_index,
        'lookup_displacement': displacement,
        'selected_case_pc': f'0x{case_pc:08x}',
        'table_index': table_index,
        'computed_store_target': f'0x{store_target:08x}',
        'identity_gate': '0xc09b4bbc',
        'deduction': 'this selected a2c48→a2b98 store addresses c09b4860, not c09b4bbc',
        'limits': [
            'The store at a2c3c is conditional (STRNE), so the target is computed but execution is not guaranteed.',
            'Other callees, interrupts, or aliased writers can still change c09b4bbc or c1401178.',
            'Normal memcpy behavior and nonoverlapping valid stack are assumed for the packet bytes.',
            'This does not prove preference survives the second guard pass or backend 5 runs.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'case': f'0x{case_pc:08x}', 'target': f'0x{store_target:08x}'}))


if __name__ == '__main__':
    main()
