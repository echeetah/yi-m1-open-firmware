#!/usr/bin/env python3
"""Read-only verification of the conditional raw c30e/f -> internal event tail."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1d75c, 'mov', 'r0, r7'),
    (0x1d760, 'bl', '#0x1cfd8'),
    (0x1d764, 'movs', 'r4, r0'),
    (0x1d768, 'beq', '#0x1d82c'),
    (0x1cfe8, 'ldr', 'r7, [pc, #0xdc]', 0xc30e),
    (0x1cfec, 'ldrh', 'r6, [sl]'),
    (0x1cfe4, 'ldr', 'r0, [pc, #0xdc]', 0x6f4),
    (0x1cff4, 'cmp', 'r6, r0'),
    (0x1cff8, 'ldrne', 'r0, [pc, #0xd0]', 0x85a),
    (0x1cffc, 'mov', 'r4, #0'),
    (0x1d000, 'addne', 'r0, r0, r7'),
    (0x1d004, 'cmpne', 'r6, r0'),
    (0x1d008, 'ldrne', 'r1, [pc, #0xc4]', 0xc14e11dd),
    (0x1d00c, 'bl', '#0xb79e4'),
    (0xb79e4, 'movne', 'r0, #0'),
    (0xb79e8, 'strbne', 'r0, [r1]'),
    (0x1d010, 'ldr', 'r0, [pc, #0xc0]', 0x6f2),
    (0x1d018, 'add', 'r0, r0, r7'),
    (0x1d01c, 'and', 'r1, r0, r6'),
    (0x1d0dc, 'cmp', 'r1, r0'),
    (0x1d0e0, 'bne', '#0x1d130'),
    (0x1d130, 'bl', '#0x3be400'),
    (0x3be400, 'mov', 'r0, r6'),
    (0x3be404, 'mov', 'r1, #0'),
    (0x1d134, 'bl', '#0xd05e4'),
    (0x1d138, 'cmp', 'r0, #1'),
    (0x1d144, 'bleq', '#0xd06a0'),
    (0x1d148, 'ldr', 'r0, [pc, #-0xa0]', 0xcb23),
    (0x1d14c, 'subs', 'r5, r6, r0'),
    (0x1d150, 'bhs', '#0x1d1c8'),
    (0x1d154, 'ldr', 'r0, [pc, #0xcf8]', 0xfffffedd),
    (0x1d158, 'subs', 'r5, r5, r0'),
    (0x1d15c, 'bhs', '#0x1d198'),
    (0x1d160, 'ldr', 'r0, [pc, #0xcf0]', 0xfffffa08),
    (0x1d164, 'subs', 'r5, r5, r0'),
    (0x1d168, 'beq', '#0x1d45c'),
    (0x1d16c, 'adds', 'r5, r5, #0xf8'),
    (0x1d170, 'adds', 'r5, r5, #2'),
    (0x1d174, 'bhs', '#0x1d350'),
    (0x1d350, 'mov', 'r0, r6'),
    (0x1d354, 'bl', '#0x2ac60'),
    (0x1d358, 'cmp', 'r6, r7'),
    (0x1d35c, 'beq', '#0x1d36c'),
    (0x1d360, 'bl', '#0x2a2e8'),
    (0x1d368, 'bne', '#0x1d384'),
    (0x1d374, 'ldr', 'r0, [pc, #0xb04]', 0x10071),
    (0x1d378, 'mov', 'r2, #4'),
    (0x1d37c, 'bl', '#0x2547c'),
    (0x1d384, 'add', 'r0, r7, #1'),
    (0x1d388, 'cmp', 'r6, r0'),
    (0x1d400, 'ldr', 'r0, [pc, #0xa80]', 0x10070),
    (0x1d404, 'mov', 'r2, #4'),
    (0x1d408, 'bl', '#0x2547c'),
    (0x1d5ac, 'ldr', 'r0, [pc, #0x8e8]', 0x6f8),
    (0x1d5bc, 'bl', '#0x38a4f0'),
    (0x1d5c0, 'mov', 'r0, r4'),
    (0x1d82c, 'bl', '#0x33fa0'),
    (0x1d858, 'ldr', 'r1, [pc, #0x664]', 0xc14e11e0),
    (0x1d85c, 'bl', '#0xf6e3c'),
    (0x1d860, 'ldrh', 'r6, [sp, #2]'),
    (0x1d864, 'ldr', 'r1, [pc, #0x65c]', 0xcb0c),
    (0x1d868, 'subs', 'r2, r6, r1'),
    (0x1d86c, 'bhs', '#0x1d8b0'),
    (0x1d870, 'adds', 'r2, r2, #2'),
    (0x1d874, 'adds', 'r2, r2, #5'),
    (0x1d878, 'bhs', '#0x1d8cc'),
    (0x1d87c, 'ldr', 'r0, [pc, #0x648]', 0xfffffefd),
    (0x1d880, 'cmp', 'r2, r0'),
    (0x1d884, 'bne', '#0x1d8c4'),
    (0x1d8c4, 'ldr', 'r0, [pc, #0x5d8]', 0xc14e11ae),
    (0x1d8c8, 'strh', 'r6, [r0]'),
    (0x1d8cc, 'b', '#0xeb80'),
    (0xeb80, 'mov', 'r0, r4'),
    (0x1d5e0, 'ldr', 'r3, [pc, #0x8bc]', 0xc14e11ae),
    (0x1d5e8, 'ldrh', 'ip, [r3]'),
    (0x1d5f4, 'bne', '#0x1d620'),
    (0x254b0, 'bl', '#0x28ddc'),
    (0x254b4, 'beq', '#0x254dc'),
    (0x28de0, 'bl', '#0x11053c'),
    (0x28de4, 'cmp', 'r0, #1'),
    (0x11053c, 'mov', 'r2, #0'),
    (0x110540, 'ldr', 'r1, [pc, #0x23c]', 0xc1422108),
    (0x110544, 'ldrb', 'r0, [r1, r2]'),
    (0x110524, 'mov', 'r2, #0'),
    (0x110528, 'cmp', 'r0, #1'),
    (0x11052c, 'ldr', 'r1, [pc, #0x250]', 0xc1422108),
    (0x110530, 'movne', 'r0, #0'),
    (0x110534, 'strb', 'r0, [r1, r2]'),
    (0x11054c, 'mov', 'r2, #0x4c'),
    (0x110550, 'b', '#0x110528'),
    (0x203b0, 'mov', 'r0, #0'),
    (0x203b4, 'bl', '#0x110524'),
    (0x2b970, 'bl', '#0x110524'),
    (0x2d524, 'bl', '#0x110524'),
    (0x122fb0, 'mov', 'r0, #0'),
    (0x122fb4, 'bl', '#0x110524'),
    (0x122fd0, 'bleq', '#0x110524'),
    (0x124f38, 'mov', 'r0, #0'),
    (0x124f3c, 'bl', '#0x110524'),
    (0x254cc, 'bl', '#0x2670c'),
    (0x254d4, 'bl', '#0x266c4'),
    (0x254dc, 'mov', 'r0, #0'),
]


MASK = 0xffffffff


def sub(a, b):
    return (a - b) & MASK, a >= b


def add(a, b):
    n = a + b
    return n & MASK, n > MASK


def trace(raw):
    r7 = 0xc30e
    assert raw != r7 + 0x6f4
    assert raw != r7 + 0x85a
    mask = (r7 + 0x6f2) & raw
    assert mask == 0xc200 and mask != r7 + 0x6f2
    v, carry1 = sub(raw, 0xcb23)
    assert not carry1
    v, carry2 = sub(v, 0xfffffedd)
    assert not carry2
    v, _ = sub(v, 0xfffffa08)
    assert v != 0
    v, _ = add(v, 0xf8)
    v, carry5 = add(v, 2)
    assert carry5 and v == raw - r7
    back, back_carry = sub(raw, 0xcb0c)
    assert not back_carry
    back, carry_a = add(back, 2)
    back, carry_b = add(back, 5)
    assert not carry_a and not carry_b
    assert back != 0xfffffefd
    return dict(raw=f'0x{raw:04x}', first_comparison='not ca02',
                second_comparison='not cb68', write_zero_to='0xc14e11dd',
                bit_mask=f'0x{mask:04x}', branch='0x1d350',
                reduced_index=v,
                post_event_return='0 (assuming ordinary callee-saved registers and normal returns)',
                post_event_fallback='0x1d82c -> zero c14e11e0 -> store raw halfword to c14e11ae',
                fallback_arithmetic=f'0x{back:08x}',
                internal_event='0x10071' if raw == r7 else
                    '0x10071 if 0x2a2e8 returns zero; otherwise 0x10070')


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, mnemonic, operands, *literal in ANCHORS:
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal:
            assert int(row['literal']['u32'], 16) == literal[0], row
        anchors.append(row)
    cases = [trace(0xc30e), trace(0xc30f)]
    direct = im.branch_candidates([0x110524, 0x110528])
    assert {r['vma'] for r in direct['0x00110524']} == {
        '0x000203b4', '0x0002b970', '0x0002d524',
        '0x00122fb4', '0x00122fd0', '0x00124f3c'}
    assert {r['vma'] for r in direct['0x00110528']} == {'0x00110550'}
    assert 0 != 1 and 1 == 1
    result = dict(scope='Conditional normal-return tail only; 0x2547c call is not proof of enqueue/delivery.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  anchors=anchors, cases=cases, direct_setter_callers=direct,
                  send_gate=dict(address='c1422108', skip_sending_if=1,
                                 enter_sender_if='byte != 1',
                                 direct_zero_callers=['0x000203b4', '0x00122fb4', '0x00124f3c'],
                                 separate_offset_0x4c_entry='0x00110550 -> 0x00110528'),
                  windows={
                      'entry_and_mask': im.disasm(0x1cfd8, 0x1d024) + im.disasm(0x1d0dc, 0x1d0e4),
                      'common_arithmetic': im.disasm(0x1d130, 0x1d180),
                      'event_10071': im.disasm(0x1d350, 0x1d390),
                      'event_10070': im.disasm(0x1d3ec, 0x1d410),
                      'send_gate': im.disasm(0x254a8, 0x254e8) + im.disasm(0x28ddc, 0x28dec),
                      'gate_reader_and_setter': im.disasm(0x110524, 0x11055c),
                      'setter_callers': im.disasm(0x203ac, 0x203bc) +
                                        im.disasm(0x2b960, 0x2b974) +
                                        im.disasm(0x2d510, 0x2d52c) +
                                        im.disasm(0x122fa0, 0x122fd4) +
                                        im.disasm(0x124f2c, 0x124f44),
                      'post_event_return': im.disasm(0x1d5ac, 0x1d5cc) + im.disasm(0x1d760, 0x1d76c),
                      'post_event_fallback': im.disasm(0x1d82c, 0x1d88c) + im.disasm(0x1d8c4, 0x1d8d0),
                      'stored_halfword_reader': im.disasm(0x1d5d8, 0x1d5fc),
                  })
    output.write_text(json.dumps(result, indent=2)+'\n')
    print(f'checked {len(anchors)} A32 anchors and both c30e/f traces; output {output}')


if __name__ == '__main__':
    main()
