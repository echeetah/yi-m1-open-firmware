#!/usr/bin/env python3
"""Read-only, byte-checked GATT UUID dispatch for GUI event 0x200102."""
import json
import sys
import uuid
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x19b864: ('add', 'r3, r0, #1'),
    0x19b868: ('stmib', 'sp, {r1, r3}'),
    0x19b86c: ('ldrb', 'r1, [r0]'),
    0x19b870: ('strb', 'r1, [sp, #0xc]'),
    0x19b894: ('movne', 'r0, sp'),
    0x19b898: ('blxne', 'r1'),
    0x278d8: ('bl', '#0x322414'),
    0x322414: ('mov', 'r4, r0'),
    0x2844c: ('ldrsb', 'r2, [r4, #0xc]'),
    0x28450: ('ldr', 'r1, [r4, #8]'),
    0x279d8: ('ldrsb', 'r2, [r4, #0xc]'),
    0x279e0: ('mov', 'r0, #5'),
    0x279e4: ('str', 'r0, [sp, #0x2c]'),
    0x27a00: ('ldr', 'r1, [r4, #8]'),
    0x27a04: ('bl', '#0x283f0'),
    0x283f4: ('add', 'r0, sp, #0x34'),
    0x283f8: ('bl', '#0x18dbb0'),
    0x27a08: ('add', 'r1, sp, #0x2c'),
    0x27a0c: ('bl', '#0x28410'),
    0x1500fc: ('ldr', 'r5, [r0, #4]'),
    0x150100: ('bl', '#0x14ebec'),
    0x150104: ('bl', '#0xe948'),
    0xe948: ('mov', 'r7, r0'),
    0xe94c: ('ldr', 'r0, [r5]'),
    0x14ebec: ('ldr', 'r1, [pc, #0x128]'),
    0x14ebf0: ('b', '#0xf10c'),
    0xf10c: ('ldr', 'r0, [r1]'),
    0x14e788: ('str', 'r0, [r1]'),
    0x15019c: ('add', 'r0, sp, #0x90'),
    0x1501b4: ('bl', '#0xedfe0'),
    0x1501b8: ('bl', '#0x163d78'),
    0x1501bc: ('add', 'r1, r5, #8'),
    0x1501c0: ('mov', 'r2, #0x10'),
    0x1501c4: ('bl', '#0x1902f8'),
    0x1501c8: ('movs', 'r6, r0'),
    0x1501d0: ('beq', '#0x150244'),
    0x1501d4: ('mov', 'r0, #3'),
    0x1501d8: ('bl', '#0x150838'),
    0x1501e4: ('mov', 'r0, #4'),
    0x1501e8: ('bl', '#0x150838'),
    0x1501f4: ('mov', 'r0, #8'),
    0x1501f8: ('bl', '#0x150838'),
    0x150204: ('mov', 'r0, #7'),
    0x150208: ('bl', '#0x150838'),
    0x15020c: ('bne', '#0x15022c'),
    0x150224: ('bl', '#0x14fad8'),
    0x15022c: ('mov', 'r0, #0xa'),
    0x150230: ('bl', '#0x150838'),
    0x150244: ('cmp', 'r7, #1'),
    0x150260: ('cmp', 'r6, #3'),
    0x150278: ('cmp', 'r6, #0'),
    0x150280: ('b', '#0x15038c'),
    0x1502b0: ('subs', 'r6, r6, #0'),
    0x1502b4: ('beq', '#0x150300'),
    0x150300: ('bl', '#0x163a64'),
    0x150314: ('ldr', 'r1, [pc, #0x3a0]'),
    0x15031c: ('bl', '#0x1900c0'),
    0x150368: ('cmp', 'r7, #1'),
    0x150378: ('beq', '#0x150398'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x150838: ('mov', 'r4, lr'),
    0x15083c: ('bl', '#0x163d78'),
    0x150840: ('add', 'r1, r5, #8'),
    0x150844: ('mov', 'r2, #0x10'),
    0x150848: ('bl', '#0x1902f8'),
    0x163d78: ('ldr', 'r1, [pc, #0x144]'),
    0x163d7c: ('rsb', 'r0, r0, r0, lsl #3'),
    0x163d80: ('add', 'r0, r1, r0, lsl #2'),
    0xedfe4: ('bl', '#0x18dbb0'),
    0xedfe8: ('mov', 'r0, #0'),
    0x1902fc: ('subs', 'r2, r2, #1'),
    0x190300: ('ldrbpl', 'r3, [r1], #1'),
    0x190304: ('ldrbpl', 'ip, [r0], #1'),
    0x190308: ('subspl', 'r3, r3, ip'),
    0x19030c: ('beq', '#0x1902fc'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x163d78, 0x163d7c)[0]['literal']['u32'] == '0xc09c3828'
    assert im.disasm(0x14ebec, 0x14ebf0)[0]['literal']['u32'] == '0xc1514a28'
    assert im.disasm(0x14e77c, 0x14e780)[0]['literal']['u32'] == '0xc1514a28'
    assert im.disasm(0x150314, 0x150318)[0]['literal']['u32'] == '0x0014fad0'
    assert im.read(0x14fad0, 2) == b'1\0'
    records = []
    for i in range(12):
        addr = 0xc09c3828 + 0x1c*i
        raw = im.read(addr, 16)
        records.append({'index': i, 'span': im.span(addr, 16),
                        'uuid': str(uuid.UUID(bytes=raw[::-1]))})
    assert records[0]['uuid'] == '41106da0-25ad-477b-a884-5038b6de4649'
    assert records[7]['uuid'] == '41106dad-25ad-477b-a884-5038b6de4649'
    assert records[0]['span']['bytes_hex'] != records[7]['span']['bytes_hex']
    result = {
        'scope': 'Static ID 0x2304 callback payload copy and UUID discriminator in event 0x200102 subtype 5; runtime state and radio carrier remain unmeasured',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'records': records,
        'string_1': im.span(0x14fad0, 2),
        'literal_a0_table': im.disasm(0x163d78, 0x163d7c)[0],
        'literal_string_1': im.disasm(0x150314, 0x150318)[0],
        'windows': {
            'callback_payload_bridge': im.disasm(0x19b84c, 0x19b89c) + im.disasm(0x278d0, 0x278f8) + im.disasm(0x279d8, 0x27a10) + im.disasm(0x283f0, 0x283fc),
            'uuid_dispatch': im.disasm(0x150194, 0x150244),
            'a0_branch': im.disasm(0x150244, 0x150284) + im.disasm(0x1502b0, 0x1502d8) + im.disasm(0x150300, 0x1503cc),
            'uuid_lookup_and_compare': im.disasm(0x150838, 0x150854) + im.disasm(0x163d78, 0x163d84) + im.disasm(0x1902f8, 0x190314),
            'index_zero_helper': im.disasm(0xedfe0, 0xedff0),
            'r7_runtime_gate': im.disasm(0x14ebec, 0x14ebf4) + im.disasm(0xf10c, 0xf114) + im.disasm(0xe948, 0xe954) + im.disasm(0x14e778, 0x14e790),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(anchors)} instruction anchors, 12 UUID records, and positive literal controls')


if __name__ == '__main__':
    main()
