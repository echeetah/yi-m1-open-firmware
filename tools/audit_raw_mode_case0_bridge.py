#!/usr/bin/env python3
"""Read-only check of raw callback's 0x8d688 -> 0x6b690(0) branch."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x6ed88: ('bl', '#0xe1914'),
    0x6ed8c: ('cmp', 'r0, #0x19'),
    0x6ed90: ('bge', '#0x6ee00'),
    0x6ed94: ('mov', 'r0, #0'),
    0x6ed98: ('bl', '#0x8d688'),
    0x6ed9c: ('beq', '#0x6ee00'),
    0x8d688: ('mov', 'r4, lr'),
    0x8d68c: ('bl', '#0x6b690'),
    0x8d690: ('cmp', 'r0, #1'),
    0x8d694: ('mov', 'pc, r4'),
    0x6b690: ('push', '{r4, lr}'),
    0x6b694: ('mov', 'r4, #0'),
    0x6b698: ('ldr', 'r2, [pc, #0xb58]'),
    0x6b69c: ('cmp', 'r0, #5'),
    0x6b6a0: ('bhi', '#0x6b748'),
    0x6b6a4: ('add', 'r1, pc, #4'),
    0x6b6a8: ('ldrb', 'r1, [r1, r0]'),
    0x6b6ac: ('add', 'pc, pc, r1, lsl #2'),
    0x6b6b8: ('bl', '#0x1b0d0'),
    0x6b6bc: ('b', '#0x6b740'),
    0x1b0d0: ('ldrb', 'r0, [r2]'),
    0x1b0d4: ('cmp', 'r0, #0'),
    0x1b0d8: ('mov', 'pc, lr'),
    0x6b740: ('beq', '#0x6b748'),
    0x6b744: ('mov', 'r4, #1'),
    0x6b748: ('b', '#0xe2e8'),
    0xe2e8: ('mov', 'r0, r4'),
    0xe2ec: ('pop', '{r4, pc}'),
    0x6ee00: ('mov', 'r4, #0'),
    0x6ee04: ('b', '#0xe2e8'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert anchors[12]['literal']['u32'] == '0xc09b2cc0'
    table = im.span(0x6b6b0, 6)
    assert bytes.fromhex(table['bytes_hex']) == bytes((1, 3, 19, 24, 30, 33))
    assert 0x6b6b4 + bytes.fromhex(table['bytes_hex'])[0] * 4 == 0x6b6b8
    # The selected synchronous branch has no memory stores other than its entry
    # push and return pop; it reads one runtime byte and returns a Boolean.
    selected = [0x6ed94, 0x6ed98, 0x8d688, 0x8d68c, 0x6b690,
                0x6b694, 0x6b698, 0x6b69c, 0x6b6a0, 0x6b6a4,
                0x6b6a8, 0x6b6ac, 0x6b6b8, 0x1b0d0, 0x1b0d4,
                0x1b0d8, 0x6b6bc, 0x6b740, 0x6b744, 0x6b748,
                0xe2e8, 0xe2ec, 0x8d690, 0x8d694]
    assert not [a for a in selected if im.disasm(a, a + 4)[0]['mnemonic'].startswith(('str', 'stm', 'swp'))]
    result = {
        'scope': 'Only the 0x6ed94 -> 0x8d688 -> 0x6b690 key-zero path',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'case_table': table,
        'dataflow': {
            'key': 0,
            'runtime_byte': 'u8[c09b2cc0]',
            'saved_data_byte': im.span(0xc09b2cc0, 1),
            'byte_zero': '0x1b0d4 Z=1 -> 0x6b740 beq -> r4=0 -> r0=0; 0x8d690 cmp 1 gives NE; 0x6ed9c not taken',
            'byte_nonzero': '0x1b0d4 Z=0 -> 0x6b744 sets r4=1 -> r0=1; 0x8d690 cmp 1 gives EQ; 0x6ed9c goes to 0x6ee00 (raw callback return 0)',
        },
        'limitations': [
            'The result applies only if 0x6ed90 does not take the earlier >=25 branch and the runtime callback really is 0x6eccc.',
            'The value of the runtime byte c09b2cc0 is not known from saved .data.',
            'The NE continuation after 0x6ed9c includes other calls and may have side effects; this audit does not classify them.',
            'Absence of a store in the selected code path does not rule out other raw-to-GUI bridges or asynchronous effects.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; case 0 yields Boolean of runtime byte')


if __name__ == '__main__':
    main()
