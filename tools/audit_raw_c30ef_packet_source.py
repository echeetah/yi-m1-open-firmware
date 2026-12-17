#!/usr/bin/env python3
"""Read-only, bounded audit of two packet-to-raw-c30e/f paths."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x25f10, 'ldr', 'r4, [pc, #0x750]', 0xc09b08bc),
    (0x25f38, 'ldrb', 'r1, [r5, #2]'),
    (0x25f78, 'cmpeq', 'r1, r2'),
    (0x25f7c, 'beq', '#0x25f94'),
    (0x25fb4, 'ldr', 'r1, [r4, #0xc]'),
    (0x25fc0, 'blxne', 'r1'),
    (0x26000, 'ldrsb', 'r1, [r0, #4]'),
    (0x26004, 'strh', 'r1, [sp, #0xd4]'),
    (0x26020, 'ldrsb', 'r0, [r0, #9]'),
    (0x26028, 'strb', 'r0, [sp, #0xd9]'),
    (0x260c4, 'bl', '#0x25efc'),
    (0x25c88, 'ldrb', 'r1, [r1, #5]'),
    (0x25c8c, 'mov', 'r0, #6'),
    (0x25c90, 'cmp', 'r1, #0x50'),
    (0x25c94, 'movne', 'r0, #7'),
    (0x25c98, 'cmpne', 'r1, #0x90'),
    (0x25c9c, 'bne', '#0x25cb8'),
    (0x25ca0, 'bl', '#0x26c38'),
    (0x26c44, 'mov', 'r4, r0'),
    (0x26c54, 'str', 'r4, [sp]'),
    (0x26c64, 'bl', '#0x350a20'),
    (0x26c68, 'bne', '#0x26c88'),
    (0x26c6c, 'ldr', 'r2, [pc, #0x134]', 0xc14e1258),
    (0x26c78, 'bl', '#0x126d88'),
    (0x26a90, 'ldr', 'r2, [pc, #0x310]', 0xc14e1258),
    (0x26a9c, 'bl', '#0x126e08'),
    (0x26aa0, 'cmp', 'r0, #0'),
    (0x26aa4, 'bne', '#0x26b14'),
    (0x26aa8, 'ldr', 'r0, [sp]'),
    (0x26ab4, 'bhi', '#0x26ae4'),
    (0x26ae8, 'bl', '#0x268d4'),
    (0x26aec, 'cmp', 'r0, #0'),
    (0x26af0, 'beq', '#0x26b0c'),
    (0x26af8, 'bl', '#0xaa618'),
    (0x2fe4cc, 'mov', 'r2, r0'),
    (0x2fe4d0, 'mov', 'r0, #1'),
    (0x268ec, 'subs', 'r3, r2, #1'),
    (0x268fc, 'ldrb', 'r8, [r8, r3]'),
    (0x26900, 'add', 'pc, pc, r8, lsl #2'),
    (0x26950, 'mov', 'r2, #0xe'),
    (0x26954, 'strb', 'r2, [r1, #2]'),
    (0x26958, 'mov', 'r2, #0xf'),
    (0x2695c, 'b', '#0x26974'),
    (0x26960, 'mov', 'r2, #0xe'),
    (0x26964, 'strb', 'r2, [r1, #2]'),
    (0x26968, 'b', '#0x26974'),
    (0x26974, 'strb', 'r2, [r1, #3]'),
    (0xaa61c, 'ldrb', 'r1, [r0, #2]'),
    (0xaa620, 'subs', 'r1, r1, #1'),
    (0xaa628, 'subs', 'r1, r1, #6'),
    (0xaa630, 'subs', 'r1, r1, #5'),
    (0xaa638, 'cmp', 'r1, #2'),
    (0xaa63c, 'beq', '#0xaa660'),
    (0xaa660, 'ldrb', 'r0, [r0, #3]'),
    (0xaa664, 'bl', '#0x1ddb8'),
    (0x1ddbc, 'bl', '#0x7fd2c'),
    (0x7fd30, 'mov', 'r2, #0x20'),
    (0x1ddc0, 'mov', 'r4, r0'),
    (0x1ddc4, 'ldr', 'r1, [pc, #0x144]', 0x440914),
    (0x1ddcc, 'bl', '#0x18dbb0'),
    (0x1ddd0, 'orr', 'r0, r4, #0xc300'),
    (0x1ddd4, 'bl', '#0x10d8a0'),
    (0x10d8a0, 'strh', 'r0, [sp]'),
    (0x10d8a4, 'mov', 'r0, sp'),
    (0x1ddd8, 'bl', '#0x1dc18'),
    (0x13d5e0, 'mov', 'r4, r0'),
    (0x1dc20, 'ldrh', 'r0, [r4]'),
    (0x1dc40, 'bl', '#0x1261c8'),
    (0x1261c8, 'bx', 'lr'),
    (0x1dc54, 'bl', '#0x1b8d8'),
    (0x1dc5c, 'bne', '#0x1ddb0'),
    (0x2f6afc, 'tst', 'r0, #0x10'),
    (0x2f6b00, 'beq', '#0x2f6b14'),
    (0x2f6b10, 'bl', '#0x2f692c'),
    (0x2f6938, 'ldrb', 'r0, [r0, #1]'),
    (0x2f6940, 'popeq', '{r0, r1, r2, r4, r5, pc}'),
    (0x2f6948, 'pophi', '{r0, r1, r2, r4, r5, pc}'),
    (0x2f6968, 'ldr', 'r4, [pc, #0x590]', 0xc159c718),
    (0x2f6978, 'add', 'r0, r4, #6'),
    (0x2f697c, 'bl', '#0x2f6894'),
    (0x2f6984, 'bne', '#0x2f69b0'),
    (0x2f699c, 'strb', 'r0, [r4, #6]'),
    (0x2f69a4, 'strb', 'r0, [r4, #7]'),
    (0x2f69b0, 'mov', 'r0, #0x104'),
    (0x2f69b4, 'ldr', 'r2, [pc, #0x540]', 0xc140e780),
    (0x2f69b8, 'strh', 'r0, [r4, #4]'),
    (0x2f69bc, 'bl', '#0x11b9f0'),
    (0x11b9f0, 'ldr', 'r0, [r2]'),
    (0x11b9f4, 'mov', 'r1, r4'),
    (0x2f69c0, 'bl', '#0x199894'),
    (0x2f6898, 'ldr', 'r5, [pc, #-0x230]', 0xc14616d4),
    (0x2f68a4, 'ldrb', 'r0, [r4, #0x10e]'),
    (0x2f68b0, 'popeq', '{r4, r5, pc}'),
    (0x2f68b4, 'ldrb', 'r0, [r4, #0xe]'),
    (0x2f68b8, 'strb', 'r0, [ip]'),
    (0x2f68c0, 'ldrb', 'r0, [r0, #0xf]'),
    (0x2f68c4, 'strb', 'r0, [r1]'),
    (0x2f68cc, 'ldrb', 'r0, [r0, #0x10]'),
    (0x2f68d0, 'strb', 'r0, [r2]'),
    (0x2f68d8, 'ldrb', 'r0, [r0, #0x11]'),
    (0x2f68dc, 'strb', 'r0, [r3]'),
    (0x2f6928, 'b', '#0x24c4c'),
    (0x24c4c, 'mov', 'r0, #1'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands, *literal in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal:
            assert int(row['literal']['u32'], 16) == literal[0], row
        anchors.append(row)
    base = 0xc09b08bc
    entries = []
    for index, key in ((36, '02018050'), (37, '02018090')):
        address = base + 16 * index
        entry = im.span(address, 16)
        assert entry['bytes_hex'][:8] == key
        assert im.u32(address + 4) == im.u32(address + 8) == 0
        assert im.u32(address + 12) == 0x25c80
        entries.append(dict(index=index, **entry))
    table = im.span(0x26904, 20)
    assert bytes.fromhex(table['bytes_hex'])[5:7] == bytes((0x12, 0x16))
    assert 0x26908 + 4 * 0x12 == 0x26950
    assert 0x26908 + 4 * 0x16 == 0x26960
    assert 14 - 1 - 6 - 5 == 2
    assert (0xc300 | 0x0f, 0xc300 | 0x0e) == (0xc30f, 0xc30e)
    assert im.read(0x440914, 0x20) == bytes(0x20)
    calls = im.branch_candidates([0x25c80, 0x26a6c, 0xaa618, 0x1ddb8, 0x1dc18, 0x2f692c])
    assert {r['vma'] for r in calls['0x000aa618']} == {'0x00025dbc', '0x00026af8'}
    assert {r['vma'] for r in calls['0x0001ddb8']} == {'0x000aa664'}
    assert {r['vma'] for r in calls['0x002f692c']} == {'0x002f6b10'}
    result = dict(
        scope='Two conditional packet keys 02 01 80 50/90 -> queue selectors 6/7 -> raw c30f/e; no target execution.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        callback_entries=entries,
        selector_table=table,
        direct_branch_candidates=calls,
        windows={
            'callback': im.disasm(0x25c80, 0x25cc0),
            'queue_send': im.disasm(0x26c38, 0x26c94),
            'queue_receive': im.disasm(0x26a6c, 0x26b10),
            'switch': im.disasm(0x268d4, 0x26904) + im.disasm(0x26950, 0x26980),
            'record_dispatch': im.disasm(0xaa618, 0xaa674),
            'raw_constructor': im.disasm(0x1ddb8, 0x1dde4),
            'upstream_ring_copy': im.disasm(0x2f6894, 0x2f68e0),
            'upstream_packet_send': im.disasm(0x2f692c, 0x2f69c4),
        },
        derived=dict(
            callback='0x00025c80', record_type=14,
            possible_upstream_packet='[c14616d4]+0x0e..0x11 -> c159c718+6..+9 -> handle [c140e780]',
            paths=[dict(key='02 01 80 50', queue_selector=6, switch_index=5,
                        switch_target='0x00026950', record_byte3=15, raw_halfword='0x0000c30f'),
                   dict(key='02 01 80 90', queue_selector=7, switch_index=6,
                        switch_target='0x00026960', record_byte3=14, raw_halfword='0x0000c30e')]),
        limitations=[
            'One conditional producer of the packet is found, but writers of ring bytes [c14616d4]+0x0e..0x11 and physical controls are unidentified.',
            'Receive, callback dispatch, queue send/receive, and raw filter gates remain runtime-conditional.',
            'Saved mutable .data entries are initial-image bytes, not a runtime camera snapshot.',
            'A32 direct-branch scan excludes indirect, Thumb, code outside trusted sections and runtime mutation.',
            'No proof of GUI event 0x400d0/1, active dialog 0x1d00, or successful pairing.',
        ],
    )
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'verified {len(anchors)} A32 anchors, two callback rows, two selectors; wrote {out}')


if __name__ == '__main__':
    main()
