#!/usr/bin/env python3
"""Read-only conditional word-zero-to-one witness in cb49 child handoff."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3a9a8: ('str', 'r7, [r0]'),
    0x3a9ac: ('ldr', 'r0, [r7, #0x14]'),
    0x3a9b0: ('str', 'r0, [sl]'),
    0x3a9b4: ('mov', 'r0, r7'),
    0x3a9b8: ('bl', '#0x3a670'),
    0x3a9bc: ('bl', '#0xcf878'),
    0x3a9c4: ('bl', '#0xee058'),
    0x3a9c8: ('bl', '#0x3c478'),
    0x3a670: ('push', '{r0, r1, r4, r5, r6, lr}'),
    0x3a674: ('bl', '#0x3a3e0'),
    0x3a678: ('bl', '#0x3eadb8'),
    0x3a67c: ('bne', '#0x3a6a0'),
    0x3a6a0: ('bl', '#0xb7954'),
    0x3a6a4: ('cmp', 'r0, r5'),
    0x3a6a8: ('beq', '#0x3a6e8'),
    0x3a6e8: ('ldr', 'r3, [pc, #0x778]'),
    0x3a6ec: ('ldr', 'r1, [r5, #0xc]'),
    0x3a6f0: ('ldr', 'r0, [r3]'),
    0x3a6f4: ('ldrb', 'r2, [r1, r0]'),
    0x3a6f8: ('tst', 'r2, #1'),
    0x3a6fc: ('popeq', '{r0, r1, r4, r5, r6, pc}'),
    0x3a700: ('mov', 'r2, r0'),
    0x3a704: ('ldr', 'r3, [pc, #0x75c]'),
    0x3a708: ('add', 'r0, r0, #1'),
    0x3a70c: ('str', 'r0, [r3]'),
    0x3a710: ('ldr', 'r3, [r5, #0x18]'),
    0x3a714: ('cmp', 'r0, r3'),
    0x3a718: ('ldreq', 'r3, [pc, #0x748]'),
    0x3a71c: ('moveq', 'r0, #0'),
    0x3a720: ('streq', 'r0, [r3]'),
    0x3a724: ('cmp', 'r2, r0'),
    0x3a728: ('popeq', '{r0, r1, r4, r5, r6, pc}'),
    0x3a72c: ('ldrb', 'r3, [r1, r0]'),
    0x3a730: ('cmp', 'r3, #1'),
    0x3a734: ('beq', '#0x3a704'),
    0x3a738: ('pop', '{r0, r1, r4, r5, r6, pc}'),
    0x3a3e0: ('ldr', 'r4, [pc, #0xa78]'),
    0x3a3e4: ('mov', 'r5, r0'),
    0x3a3e8: ('ldr', 'r0, [r4, #0x18]'),
    0x3eadb8: ('mov', 'r6, #0'),
    0x3eadbc: ('cmp', 'r0, #0'),
    0xb7954: ('ldr', 'r1, [pc, #-0x3f8]'),
    0xb7958: ('ldr', 'r0, [r1]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, target in ((0x3a6e8, 0xc140e97c), (0x3a704, 0xc140e97c),
                       (0x3a3e0, 0xc1414ce4), (0xb7954, 0xc140e980)):
        assert image.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{target:08x}'
    children = []
    for addr, pointer in ((0xc09b1678, 0xc150b546), (0xc09b25a8, 0xc150b533)):
        assert image.u32(addr + 12) == pointer
        assert image.u32(addr + 20) == 0
        count = image.u32(addr + 24)
        assert count in (1, 3)
        children.append(dict(address=f'0x{addr:08x}',
                             byte_pointer=f'0x{pointer:08x}',
                             saved_word_offset_0x14='0x00000000', count=count,
                             conditional_runtime_bytes=[f'[{pointer:#010x}]&1=1',
                                                        f'[{pointer + 1:#010x}]!=1']))
    result = {
        'scope': 'Conditional local 0->1 c140e97c transition inside second 0x3a670 call of cb49 one-nibble branch',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'children': children,
        'witness': [
            '0x3a9a8 sets c140e980 to selected child; 0x3a9b0 writes saved child [+0x14]=0 to c140e97c.',
            '0x3a9b8 calls 0x3a670 with r0=child. If [c1414ce4+0x18]!=0, its 0x3eadb8 BNE skips initialization.',
            '0xb7954 reloads c140e980; if still child, equality sends flow to 0x3a6e8.',
            'At word index 0, byte0 bit0=1 enables 0x3a70c word=1; child count 3 or 1 does not wrap 1 for count 3, while count 1 wraps to 0.',
            'For child c09b1678 count=3 and byte1!=1, the loop then returns with word=1 before the post-increment selector.',
            'For child c09b25a8 count=1, 0x3a720 wraps word=1 back to 0; this exact two-byte witness does not restore 1.'
        ],
        'limitations': [
            'The saved byte pointers address runtime RAM and their values are not established.',
            'Other indirect calls, the first 0x3a670 call, and concurrent writes are not analyzed as one global execution.',
            'A local restored word does not establish c140e8e6=1, cb49 delivery, or GUI pairing.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; conditional child word restore with count distinction')


if __name__ == '__main__':
    main()
