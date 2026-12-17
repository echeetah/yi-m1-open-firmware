#!/usr/bin/env python3
"""Bounded static contract for the button FIFO-to-mailbox sender gates."""
import json
import sys
from pathlib import Path

from trusted_image import Image


ANCHORS = {
    0x2f692c: ('push', '{r0, r1, r2, r4, r5, lr}'),
    0x2f6930: ('ldr', 'r5, [pc, #-0x2c8]'),
    0x2f6934: ('ldr', 'r0, [r5]'),
    0x2f6938: ('ldrb', 'r0, [r0, #1]'),
    0x2f693c: ('cmp', 'r0, #0'),
    0x2f6940: ('popeq', '{r0, r1, r2, r4, r5, pc}'),
    0x2f6944: ('cmp', 'r0, #2'),
    0x2f6948: ('pophi', '{r0, r1, r2, r4, r5, pc}'),
    0x2f694c: ('ldr', 'r2, [pc, #0x5a8]'),
    0x2f6950: ('bl', '#0xe150'),
    0x2f6954: ('bl', '#0x199b18'),
    0x2f6958: ('cmp', 'r0, #0'),
    0x2f695c: ('bne', '#0x2f6968'),
    0x2f6960: ('bl', '#0x3f1c54'),
    0x2f6964: ('popne', '{r0, r1, r2, r4, r5, pc}'),
    0x2f6968: ('ldr', 'r4, [pc, #0x590]'),
    0x2f696c: ('add', 'r3, r4, #9'),
    0x2f6970: ('add', 'r2, r4, #8'),
    0x2f6974: ('add', 'r1, r4, #7'),
    0x2f6978: ('add', 'r0, r4, #6'),
    0x2f697c: ('bl', '#0x2f6894'),
    0x2f6980: ('cmp', 'r0, #0'),
    0x2f6984: ('bne', '#0x2f69b0'),
    0x2f6988: ('ldr', 'r0, [r5]'),
    0x2f698c: ('ldrb', 'r0, [r0, #1]'),
    0x2f6990: ('cmp', 'r0, #2'),
    0x2f6994: ('popne', '{r0, r1, r2, r4, r5, pc}'),
    0x2f6998: ('mov', 'r0, #1'),
    0x2f699c: ('strb', 'r0, [r4, #6]'),
    0x2f69a0: ('mov', 'r0, #0xf'),
    0x2f69a4: ('strb', 'r0, [r4, #7]'),
    0x2f69a8: ('mov', 'r0, #0'),
    0x2f69ac: ('strh', 'r0, [r4, #8]'),
    0x2f69b0: ('mov', 'r0, #0x104'),
    0x2f69b4: ('ldr', 'r2, [pc, #0x540]'),
    0x2f69b8: ('strh', 'r0, [r4, #4]'),
    0x2f69bc: ('bl', '#0x11b9f0'),
    0x2f69c0: ('bl', '#0x199894'),
    0x2f69c4: ('ldr', 'r1, [pc, #0x538]'),
    0x2f69c8: ('bl', '#0x395ea8'),
    0x2f69cc: ('bl', '#0x19580c'),
    0x2f69d0: ('ldr', 'r0, [r5]'),
    0x2f69d4: ('mov', 'r1, #0xff'),
    0x2f69d8: ('strb', 'r1, [r0, #1]'),
    0xe150: ('ldr', 'r0, [r2]'),
    0xe154: ('mov', 'r1, sp'),
    0x199b1c: ('mov', 'r6, r1'),
    0x199b20: ('sub', 'r1, r0, #1'),
    0x199b24: ('cmp', 'r1, #0x96'),
    0x199b30: ('ldr', 'r1, [pc, #0x88]'),
    0x199b44: ('ldr', 'r0, [r5, #8]'),
    0x199b48: ('mov', 'r4, #0'),
    0x199b50: ('mvneq', 'r4, #0x29'),
    0x199b54: ('beq', '#0x199b74'),
    0x199b58: ('ldr', 'r0, [r5, #0xc]'),
    0x199b5c: ('str', 'r0, [r6]'),
    0x199b64: ('bl', '#0x3f40'),
    0x199b68: ('str', 'r0, [r6, #4]'),
    0x199b6c: ('ldr', 'r0, [r5, #0x14]'),
    0x199b70: ('str', 'r0, [r6, #8]'),
    0x199bb8: ('mov', 'r0, r4'),
    0x199bbc: ('pop', '{r4, r5, r6, r7, pc}'),
    0x1998a0: ('cmp', 'r1, #0x96'),
    0x1998a4: ('mvnhs', 'r0, #0x11'),
    0x1998a8: ('pophs', '{r4, r5, r6, r7, pc}'),
    0x1998c4: ('mov', 'r4, #0'),
    0x1998cc: ('mvneq', 'r4, #0x29'),
    0x1998d0: ('beq', '#0x199960'),
    0x1998e8: ('mvnle', 'r4, #0x10'),
    0x1998ec: ('ble', '#0x199960'),
    0x199938: ('cmp', 'r1, #0'),
    0x199940: ('bne', '#0x19991c'),
    0x199944: ('str', 'r1, [r6]'),
    0x199948: ('ldr', 'r0, [r5, #0x14]'),
    0x199958: ('streq', 'r6, [r5, #0x14]'),
    0x3f1c54: ('ldr', 'r0, [sp, #8]'),
    0x3f1c58: ('cmp', 'r0, #0'),
    0x3f40: ('ldr', 'r1, [r0]'),
    0x3f48: ('ldrne', 'r0, [r1, #8]'),
    0x2f68a4: ('ldrb', 'r0, [r4, #0x10e]'),
    0x2f68a8: ('cmp', 'r0, #0'),
    0x2f68ac: ('bl', '#0x3cf9b8'),
    0x2f68b0: ('popeq', '{r4, r5, pc}'),
    0x2f68ec: ('strb', 'r0, [r4, #0x10e]'),
    0x2f6928: ('b', '#0x24c4c'),
    0x24c4c: ('mov', 'r0, #1'),
    0x3cf9b8: ('lsleq', 'r0, r0, #0x18'),
    0x3cf9bc: ('asreq', 'r0, r0, #0x18'),
    0x11b9f0: ('ldr', 'r0, [r2]'),
    0x11b9f4: ('mov', 'r1, r4'),
    0x395ea8: ('ldr', 'r0, [r1]'),
    0x395eac: ('mov', 'r1, #1'),
    0xee9b4: ('mov', 'ip, lr'),
    0xee9b8: ('bl', '#0x3509a8'),
    0xee9bc: ('mov', 'r2, #1'),
    0xee9c0: ('mov', 'pc, ip'),
    0x3509a8: ('str', 'r0, [sp]'),
    0x3509ac: ('ldr', 'r0, [r4]'),
    0x3509b0: ('mov', 'pc, lr'),
    0x2f6a6c: ('add', 'r3, sp, #4'),
    0x2f6a7c: ('bl', '#0xee9b4'),
    0x2f6a80: ('bl', '#0x1959d4'),
    0x1959fc: ('mov', 'fp, r3'),
    0x2f6ab0: ('bl', '#0x2f70e4'),
    0x2f6af8: ('ldr', 'r0, [sp, #4]'),
    0x2f6afc: ('tst', 'r0, #0x10'),
    0x2f6b00: ('beq', '#0x2f6b14'),
    0x2f6b10: ('bl', '#0x2f692c'),
    0x2fd8d0: ('ldr', 'r1, [pc, #-0x84]'),
    0x2fd8d4: ('ldr', 'r0, [r1]'),
    0x2f70ec: ('bl', '#0x2fd8d0'),
    0x2f70f0: ('ldrb', 'r1, [r0, #2]'),
    0x2f70f8: ('ldrb', 'r2, [r0, #3]'),
    0x2f7120: ('tst', 'r1, #0xf0'),
    0x2f7124: ('beq', '#0x2f71f4'),
    0x2f71f4: ('orr', 'r1, r2, r1, lsl #4'),
    0x2f71f8: ('cmp', 'r1, #0xf4'),
    0x2f71fc: ('bne', '#0x2f7244'),
    0x2f7200: ('mov', 'r2, #1'),
    0x2f7204: ('ldrb', 'r1, [r0, #1]'),
    0x2f7208: ('strb', 'r2, [r0, #1]'),
    0x2f7244: ('cmp', 'r1, #0x74'),
    0x2f7248: ('bne', '#0x2f7270'),
    0x2f724c: ('ldrb', 'r1, [r0, #1]'),
    0x2f7250: ('cmp', 'r1, #0'),
    0x2f7254: ('movne', 'r1, #2'),
    0x2f7258: ('strbne', 'r1, [r0, #1]'),
    0x2fda0c: ('bl', '#0x19971c'),
    0x2fda14: ('str', 'r0, [r1]'),
    0x25fe8: ('ldr', 'r2, [pc, #0x67c]'),
    0x25ff0: ('bl', '#0x1999c4'),
    0x26008: ('ldrsb', 'r1, [r0, #6]'),
    0x2600c: ('strb', 'r1, [sp, #0xd6]'),
    0x26020: ('ldrsb', 'r0, [r0, #9]'),
    0x26028: ('strb', 'r0, [sp, #0xd9]'),
}

LITERALS = {
    0x2f6930: 0xc14616d4,
    0x2f694c: 0xc140e780,
    0x2f6968: 0xc159c718,
    0x2f69b4: 0xc140e780,
    0x2f69c4: 0xc140e350,
    0x199b30: 0xc15d5cfc,
    0x25fe8: 0xc140e780,
    0x2fd8d0: 0xc14616d4,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, hex(a)
        if a in LITERALS:
            assert int(row['literal']['u32'], 16) == LITERALS[a], hex(a)
        rows.append(row)
    callers = im.branch_candidates([0x2f692c, 0x25fd8, 0x2f70e4])
    assert [r['vma'] for r in callers['0x002f692c']] == ['0x002f6b10']
    assert [r['vma'] for r in callers['0x00025fd8']] == ['0x000262ec']
    assert '0x002f6ab0' in [r['vma'] for r in callers['0x002f70e4']]
    result = {
        'classification': 'static, conditional sender/receiver contract; camera untested',
        'container_sha256': im.manifest['container_sha256'],
        'anchor_count': len(rows),
        'anchors': rows,
        'direct_branch_candidates': callers,
        'query_outputs_on_success': {
            'caller_sp': 'descriptor+0x0c',
            'caller_sp+4': '0x3f40(descriptor)',
            'caller_sp+8': 'descriptor+0x14',
        },
        'sender_gates': [
            'mode byte at [*c14616d4+1] must be 1 or 2',
            'query status != 0 proceeds; status == 0 checks third output and returns when descriptor+0x14 != 0',
            'empty FIFO returns in mode 1; mode 2 creates 01 0f 00 00',
            'nonempty FIFO pops four bytes before the send attempt',
        ],
        'mode_writers': [
            '0x2f7208: object[1] = 1 when (object[3] | (object[2] << 4)) == 0xf4 on the object[2]&0xf0==0 branch',
            '0x2f7258: object[1] = 2 when the same expression == 0x74 and prior object[1] != 0',
            '0x2f69d8: object[1] = 0xff after the local send-attempt path',
        ],
        'limitation': 'No runtime state, physical key mapping, mailbox delivery or GUI event is proven; direct caller scan excludes indirect calls.',
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + '\n')
    print(f'checked {len(rows)} ARM anchors and three positive direct-caller controls')


if __name__ == '__main__':
    main()
