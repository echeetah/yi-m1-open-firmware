#!/usr/bin/env python3
"""Read-only audit of the hardware-status 50/90 path and its packet header."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2f615c, 'mov', 'r0, #0x21c'),
    (0x2f6160, 'bl', '#0x2f6fd8'),
    (0x2f6168, 'mov', 'r5, r0'),
    (0x2f6194, 'mov', 'r0, #0x308'),
    (0x2f6198, 'bl', '#0x2f6fd8'),
    (0x2f61a0, 'str', 'r7, [sp, #0x10]'),
    (0x2f6ff8, 'orr', 'r0, r0, #0x22000000'),
    (0x2f6ffc, 'ldr', 'r1, [r0]'),
    (0x2f7004, 'moveq', 'r0, r1'),
    (0x2f6410, 'bic', 'r0, sb, #0xf8000000'),
    (0x2f6414, 'and', 'r1, r6, #0x9200000'),
    (0x2f6418, 'orrs', 'r0, r0, r1'),
    (0x2f6420, 'beq', '#0x2f6518'),
    (0x2f6520, 'ldrpl', 'r0, [sp, #0x10]'),
    (0x2f652c, 'lsls', 'r0, r0, #1'),
    (0x2f6530, 'bpl', '#0x2f6558'),
    (0x2f6534, 'and', 'r0, r5, #0xc000000'),
    (0x2f6538, 'lsr', 'r5, r0, #0x1a'),
    (0x2f653c, 'cmp', 'r5, #1'),
    (0x2f6540, 'ldreq', 'r4, [pc, #0x1cc]', 0x02018050),
    (0x2f6544, 'beq', '#0x2f678c'),
    (0x2f6548, 'cmp', 'r5, #2'),
    (0x2f654c, 'ldrne', 'r4, [pc, #0x1c4]', 0x02018010),
    (0x2f6550, 'ldreq', 'r4, [pc, #0x1c4]', 0x02018090),
    (0x2f6554, 'b', '#0x2f678c'),
    (0x2f678c, 'ldr', 'r1, [pc, #-0xb0]', 0x01010000),
    (0x2f6790, 'lsl', 'r0, r4, #0x10'),
    (0x2f6794, 'orr', 'r4, r1, r0, lsr #16'),
    (0x2f6798, 'str', 'r4, [sp]'),
    (0x2f67c4, 'cmp', 'r8, #0'),
    (0x2f67c8, 'beq', '#0x2f67e8'),
    (0x2f67cc, 'orr', 'r4, r4, #0x800'),
    (0x2f67d0, 'str', 'r4, [sp]'),
    (0x2f6804, 'ldrb', 'r3, [sp]'),
    (0x2f6808, 'bl', '#0x2f6f40'),
    (0x2f680c, 'ldrb', 'r0, [sp, #3]'),
    (0x2f6810, 'bl', '#0x2f6070'),
    (0x2f6f40, 'ldrb', 'r2, [sp, #1]'),
    (0x2f6f44, 'ldrb', 'r1, [sp, #2]'),
    (0x2f6074, 'ldr', 'r6, [pc, #0x5f4]', 0xc14616d4),
    (0x2f607c, 'ldr', 'r4, [r6]'),
    (0x2f6100, 'ldrb', 'r5, [r4, #0x10e]'),
    (0x2f6104, 'cmp', 'r5, #0x40'),
    (0x2f6108, 'addlo', 'ip, r4, r5, lsl #2'),
    (0x2f610c, 'strblo', 'r1, [ip, #0xf]'),
    (0x2f6110, 'strblo', 'r2, [ip, #0x10]'),
    (0x2f6114, 'strblo', 'r3, [ip, #0x11]'),
    (0x2f6118, 'strblo', 'r0, [ip, #0xe]'),
    (0x2f6120, 'strblo', 'r0, [r4, #0x10e]'),
    (0x2f6898, 'ldr', 'r5, [pc, #-0x230]', 0xc14616d4),
    (0x2f68b4, 'ldrb', 'r0, [r4, #0xe]'),
    (0x2f68b8, 'strb', 'r0, [ip]'),
    (0x2f68c0, 'ldrb', 'r0, [r0, #0xf]'),
    (0x2f68c4, 'strb', 'r0, [r1]'),
    (0x2f68cc, 'ldrb', 'r0, [r0, #0x10]'),
    (0x2f68d0, 'strb', 'r0, [r2]'),
    (0x2f68d8, 'ldrb', 'r0, [r0, #0x11]'),
    (0x2f68dc, 'strb', 'r0, [r3]'),
    (0x2f69b4, 'ldr', 'r2, [pc, #0x540]', 0xc140e780),
    (0x2f69bc, 'bl', '#0x11b9f0'),
    (0x2f69c0, 'bl', '#0x199894'),
    (0x26000, 'ldrsb', 'r1, [r0, #4]'),
    (0x26020, 'ldrsb', 'r0, [r0, #9]'),
    (0x25f38, 'ldrb', 'r1, [r5, #2]'),
    (0x25f44, 'ldrbeq', 'r1, [r5, #3]'),
    (0x25f54, 'ldrb', 'r2, [r5, #4]'),
    (0x25f70, 'ldrbeq', 'r1, [r5, #5]'),
    (0x2fb400, 'ldr', 'r3, [pc, #0x334]', 0x02018056),
    (0x2fb53c, 'ldr', 'r3, [pc, #0x204]', 0x02018096),
    (0x2fbc1c, 'ldr', 'r3, [pc, #0xaf8]', 0x02018028),
    (0x2fba2c, 'ldr', 'r3, [pc, #0xcdc]', 0x02018001),
    (0x2fbcac, 'ldr', 'r3, [pc, #0xa70]', 0x02018002),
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
    callers = im.branch_candidates([0x2f6070])['0x002f6070']
    assert len(callers) == 15
    assert {r['vma'] for r in callers} == {
        '0x002f6810', '0x002f6a20', '0x002f6da8', '0x002f7aac', '0x002f7b20',
        '0x002f9b10', '0x002f9ddc', '0x002fa5a4', '0x002fb35c', '0x002fb418',
        '0x002fb554', '0x002fba44', '0x002fbc34', '0x002fbcc8', '0x002fd080'}
    derived = []
    for status_code, word in ((1, 0x02018050), (2, 0x02018090)):
        normalized = 0x01010000 | ((word << 16 & 0xffffffff) >> 16)
        assert normalized in (0x01018050, 0x01018090)
        assert normalized.to_bytes(4, 'big')[:2] == b'\x01\x01'
        derived.append(dict(mmio_21c_bits_26_27=status_code,
                            selected_word=f'0x{word:08x}',
                            normalized_word=f'0x{normalized:08x}',
                            ring_bytes_no_r8_flag=normalized.to_bytes(4, 'big').hex(),
                            callback_key_prefix='0201', prefix_matches=False))
    assert im.read(0xc09b0afc, 4) == bytes.fromhex('02018050')
    assert im.read(0xc09b0b0c, 4) == bytes.fromhex('02018090')
    result = dict(
        scope='Conditional local 0x50/0x90 literal path into ring; header mismatch against two callback keys.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        ring_writer_direct_callers=callers,
        selected_windows={
            'status_selection': im.disasm(0x2f6518, 0x2f6558),
            'header_rewrite': im.disasm(0x2f6788, 0x2f67d4),
            'ring_write': im.disasm(0x2f6070, 0x2f612c),
            'packet_read_send': im.disasm(0x2f6894, 0x2f692c) + im.disasm(0x2f692c, 0x2f69c4),
        },
        derived=derived,
        limitations=[
            'Only this selected branch through 0x2f678c is proven to rewrite the header; 14 other direct ring-writer callers remain potential sources.',
            'Early gates to 0x2f6534 and actual MMIO state are not established on a camera.',
            'The normalized words can acquire bit 0x800 when r8 is nonzero, but their leading 01 01 bytes remain distinct from callback keys 02 01.',
            'Mutable ring/table memory and indirect, Thumb or external code are outside this local static conclusion.',
        ],
    )
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'verified {len(anchors)} A32 anchors and {len(callers)} direct ring-writer callers; wrote {out}')


if __name__ == '__main__':
    main()
