#!/usr/bin/env python3
"""Read-only A32 audit of three computed table operations in a8aa8."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x2d808: ('ldr', 'r1, [pc, #0x21c]'),
    0x2d814: ('b', '#0xa8aa8'),
    0xa8aa8: ('push', '{r4, r5, lr}'),
    0xa8ab8: ('ldr', 'r0, [pc, #0x41c]'),
    0xa8abc: ('str', 'r0, [sp]'),
    0xa8acc: ('ldr', 'r1, [pc, #0x40c]'),
    0xa8ad0: ('ldr', 'r0, [r1, #0x1c]'),
    0xa8afc: ('ldr', 'r1, [pc, #0x3dc]'),
    0xa8b00: ('ldr', 'r0, [r1, #0x24]'),
    0xa8b78: ('ldr', 'r0, [pc, #0x36c]'),
    0xa8b80: ('strb', 'r1, [r0]'),
    0xa8b88: ('strb', 'r1, [r0, #1]'),
    0xa8b90: ('strb', 'r1, [r0, #2]'),
    0xa8b98: ('mov', 'r4, #0x10'),
    0xa8b9c: ('strb', 'r1, [r0, #3]'),
    0xa8ba0: ('mov', 'r0, #0xa0'),
    0xa8ba4: ('bl', '#0x13b764'),
    0x13b764: ('strb', 'r0, [sp, #2]'),
    0x13b768: ('mov', 'r0, #1'),
    0x13b76c: ('strb', 'r0, [sp, #3]'),
    0xa8ba8: ('mov', 'r0, sp'),
    0xa8bac: ('bl', '#0xa2b98'),
    0xa8bb0: ('strb', 'r4, [sp, #2]'),
    0xa8bb4: ('mov', 'r5, #2'),
    0xa8bb8: ('strb', 'r5, [sp, #3]'),
    0xa8bbc: ('mov', 'r0, sp'),
    0xa8bc0: ('bl', '#0xa8a24'),
    0xa8bc4: ('strb', 'r4, [sp, #2]'),
    0xa8bc8: ('strb', 'r5, [sp, #3]'),
    0xa8bd4: ('mov', 'r0, sp'),
    0xa8bd8: ('bl', '#0xa2b98'),
    0xa8a28: ('mov', 'r4, r0'),
    0xa8a2c: ('ldr', 'r0, [pc, #0x49c]'),
    0xa8a30: ('ldrb', 'r2, [r4, #2]'),
    0xa8a38: ('bl', '#0x18e764'),
    0xa8a80: ('mov', 'r1, #0x10'),
    0xa8a84: ('ldrb', 'r0, [r4, #3]'),
    0xa8a94: ('ldr', 'r1, [pc, #0x43c]'),
    0xa8a98: ('ldr', 'r0, [r1, r0, lsl #2]'),
    0xa8a9c: ('bl', '#0x1605c'),
    0x1605c: ('lsr', 'r1, r0, #0x18'),
    0x16060: ('strb', 'r1, [r4, #4]'),
    0x1606c: ('strb', 'r1, [r4, #5]'),
    0x16078: ('strb', 'r1, [r4, #6]'),
    0x1607c: ('strb', 'r0, [r4, #7]'),
    0xa2ba4: ('ldrb', 'r2, [r4, #2]'),
    0xa2bac: ('bl', '#0x18e764'),
    0xa2c00: ('ldrb', 'r0, [r4, #3]'),
    0xa2c2c: ('ldr', 'r3, [pc, #0xa7c]'),
    0xa2c30: ('add', 'r1, r0, r1, lsl #4'),
    0xa2c3c: ('strne', 'r2, [r3, r1, lsl #2]'),
}


def lookup(im, base, key):
    keys = im.read(base + 0x12, 8)
    index = keys.index(key)
    off = struct.unpack('<H', im.read(base + 0x12 - (2 * index + 4), 2))[0]
    return {'keys': keys.hex(), 'key_index': index, 'case_offset': off}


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
    assert rows['0x000a8ab8']['literal']['u32'] == '0x010a0004'
    assert rows['0x000a8acc']['literal']['u32'] == '0xc14038e4'
    assert rows['0x000a8afc']['literal']['u32'] == '0xc14038e4'
    assert rows['0x000a8b78']['literal']['u32'] == '0xc141a264'
    assert rows['0x000a8a2c']['literal']['u32'] == '0x0053092c'
    assert rows['0x000a8a94']['literal']['u32'] == '0xc09b46a0'
    assert rows['0x000a2c2c']['literal']['u32'] == '0xc09b46a0'

    write_a0 = lookup(im, 0x0053010c, 0xa0)
    write_10 = lookup(im, 0x0053010c, 0x10)
    read_10 = lookup(im, 0x0053092c, 0x10)
    assert write_a0['key_index'] == 7 and write_a0['case_offset'] == 0x38
    assert write_10['key_index'] == 3 and write_10['case_offset'] == 0x40
    assert read_10['key_index'] == 3 and read_10['case_offset'] == 0x38
    assert im.disasm(0xa2bbc + write_a0['case_offset'],
                     0xa2bc0 + write_a0['case_offset'])[0]['operands'] == 'r1, #7'
    assert im.disasm(0xa2bbc + write_10['case_offset'],
                     0xa2bc0 + write_10['case_offset'])[0]['operands'] == 'r1, #0x10'
    assert im.disasm(0xa8a48 + read_10['case_offset'],
                     0xa8a4c + read_10['case_offset'])[0]['operands'] == 'r1, #0x10'

    cases = []
    for kind, key, subindex, group in (
        ('first_conditional_write', 0xa0, 1, 7),
        ('middle_read', 0x10, 2, 16),
        ('last_conditional_write', 0x10, 2, 16),
    ):
        index = subindex + 16 * group
        target = 0xc09b46a0 + 4 * index
        cases.append({'operation': kind, 'packet_byte_2': key,
                      'packet_byte_3': subindex, 'table_group': group,
                      'table_index': index, 'target': f'0x{target:08x}'})
    assert [case['target'] for case in cases] == [
        '0xc09b4864', '0xc09b4aa8', '0xc09b4aa8']
    assert all(case['target'] != '0xc09b4bbc' for case in cases)
    evidence = {
        'scope': 'direct A32 a8aa8 route after 2d808; normal ABI-conforming returns and valid stack',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'a2b98_a0_lookup': write_a0,
        'a2b98_10_lookup': write_10,
        'a8a24_10_lookup': read_10,
        'computed_table_operations': cases,
        'middle_read_result': '1605c writes the four bytes of the fetched word to packet+4..+7 through r4, which a8a24 set to its packet argument',
        'direct_config_reads': ['c14038e4+0x1c', 'c14038e4+0x24'],
        'direct_other_ram_store': 'c141a264..c141a267',
        'deduction': 'none of these three computed table operations targets c09b4bbc or c1401178; two stores are conditional',
        'limits': [
            'Nested callees other than the shown 1605c body, especially packet producers, may have separate side effects.',
            'This does not exhaust indirect writers of the identity gate or the persisted preference carrier.',
            'It does not establish the runtime USB status or selection of backend 5.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'targets': [case['target'] for case in cases]}))


if __name__ == '__main__':
    main()
