#!/usr/bin/env python3
"""Read-only local effect proof for the sole nonzero-code table callback."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


EXPECTED = {
    0x25d30: ('str', 'lr, [sp, #-4]!'),
    0x25d34: ('sub', 'sp, sp, #0x98'),
    0x25d38: ('mov', 'r0, #2'),
    0x25d3c: ('bl', '#0x8f554'),
    0x25d40: ('cmp', 'r0, #0'),
    0x25d44: ('bne', '#0x25d94'),
    0x25d48: ('bl', '#0x3bf68c'),
    0x25d4c: ('mov', 'r0, #1'),
    0x25d50: ('bl', '#0x8f554'),
    0x25d54: ('mov', 'r2, #0x98'),
    0x25d58: ('ldr', 'r1, [pc, #-0x1b4]'),
    0x25d5c: ('mov', 'r0, sp'),
    0x25d60: ('bl', '#0x18dbb0'),
    0x25d64: ('ldr', 'r0, [pc, #-0x1bc]'),
    0x25d68: ('str', 'r0, [sp]'),
    0x25d6c: ('bl', '#0x11053c'),
    0x25d70: ('cmp', 'r0, #1'),
    0x25d74: ('beq', '#0x25d94'),
    0x25d78: ('ldr', 'r1, [pc, #-0x1dc]'),
    0x25d7c: ('bl', '#0x350998'),
    0x25d80: ('bl', '#0x198eec'),
    0x25d84: ('bl', '#0x266e0'),
    0x25d88: ('bl', '#0x126d88'),
    0x25d8c: ('bl', '#0x266c4'),
    0x25d90: ('bl', '#0x198d64'),
    0x25d94: ('b', '#0x25914'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = im.disasm(0x25d30, 0x25d98)
    assert len(rows) == len(EXPECTED)
    for row in rows:
        pc = int(row['vma'], 16)
        assert (row['mnemonic'], row['operands']) == EXPECTED[pc], (hex(pc), row)
    assert rows[13]['literal']['u32'] == '0x00800e11'
    assert rows[18]['literal']['u32'] == '0xc140e5e4'
    assert not any('r5' in row['operands'] or 'r6' in row['operands'] for row in rows)
    assert im.u32(0xc09b08bc + 40*16 + 12) == 0x25d30
    assert im.u32(0xc09b08bc + 41*16 + 12) == 0x25d30
    result = {
        'scope': 'Local body of callback 0x25d30 used by the two nonzero-code saved table rows',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'callback_rows': [40, 41], 'body': rows,
        'local_facts': [
            'Incoming r0 input-packet pointer is overwritten with immediate 2 before any local dereference.',
            'No local instruction refers to r5 or r6 by register name in this body.',
            'On the gated send path, callback fills its own 0x98-byte stack buffer, sets its first word to 0x800e11, and calls 0x126d88.'
        ],
        'limits': [
            'No claim about hidden effects of callees, asynchronous callbacks, saved registers, global aliases or live RAM.',
            'The separate 0x800e11 send is conditional on the shown gates and delivery is unobserved.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('26 A32 body instructions; r0 overwritten; gated separate GUI code 0x800e11')


if __name__ == '__main__':
    main()
