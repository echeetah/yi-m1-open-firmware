#!/usr/bin/env python3
"""Read-only bounded proof of code-word flow across table callback and GUI send."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x25f04: ('mov', 'r6, r0'),
    0x25f08: ('bl', '#0xf6c50'),
    0xf6c50: ('mov', 'r0, sp'),
    0xf6c54: ('mov', 'r5, r1'),
    0x25f0c: ('bl', '#0x150b5c'),
    0x25f10: ('ldr', 'r4, [pc, #0x750]'),
    0x25f80: ('add', 'r4, r4, #0x10'),
    0x25f84: ('ldr', 'r1, [r4, #4]'),
    0x25f88: ('cmn', 'r1, #1'),
    0x25f94: ('ldr', 'r2, [r4, #8]'),
    0x25fa4: ('blx', 'r2'),
    0x25fa8: ('cmp', 'r0, #0'),
    0x25fac: ('bne', '#0x25fc4'),
    0x25fb0: ('ldr', 'r0, [r4, #4]'),
    0x25fb4: ('ldr', 'r1, [r4, #0xc]'),
    0x25fb8: ('str', 'r0, [sp]'),
    0x25fbc: ('bl', '#0x266f4'),
    0x266f4: ('cmp', 'r1, #0'),
    0x266f8: ('movne', 'r0, r5'),
    0x266fc: ('mov', 'pc, lr'),
    0x25fc0: ('blxne', 'r1'),
    0x25fc4: ('mov', 'r2, #0x1c'),
    0x25fc8: ('bl', '#0x32242c'),
    0x32242c: ('mov', 'r1, sp'),
    0x322430: ('mov', 'r0, r6'),
    0x25fcc: ('bl', '#0x18dbb0'),
    0x260bc: ('add', 'r1, sp, #0xd4'),
    0x260c0: ('add', 'r0, sp, #0xb8'),
    0x260c4: ('bl', '#0x25efc'),
    0x260c8: ('ldr', 'r0, [sp, #0xb8]'),
    0x260cc: ('cmp', 'r0, #0'),
    0x260d0: ('beq', '#0x261d4'),
    0x260e8: ('add', 'r1, sp, #0xb8'),
    0x260ec: ('ldr', 'r0, [r4, #4]'),
    0x260f0: ('mov', 'r2, #0x1c'),
    0x260f4: ('bl', '#0x126d88'),
    0x25d30: ('str', 'lr, [sp, #-4]!'),
    0x25d34: ('sub', 'sp, sp, #0x98'),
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
    assert im.disasm(0x25f10, 0x25f14)[0]['literal']['u32'] == '0xc09b08bc'
    rows = []
    base = 0xc09b08bc
    for i in range(63):
        address = base + 16*i
        key, code, guard, cb = [im.u32(address + j) for j in (0, 4, 8, 12)]
        rows.append({'index': i, 'vma': f'0x{address:08x}', 'key': f'0x{key:08x}',
                     'code': f'0x{code:08x}', 'guard': f'0x{guard:08x}',
                     'callback': f'0x{cb:08x}', 'bytes_hex': im.read(address, 16).hex()})
    working = rows[:62]
    assert rows[62]['code'] == '0xffffffff'
    nonzero = [r for r in working if int(r['code'], 16) != 0]
    with_cb = [r for r in working if int(r['callback'], 16) != 0]
    guarded = [r for r in working if int(r['guard'], 16) != 0]
    nonzero_cb = [r for r in nonzero if int(r['callback'], 16) != 0]
    assert (len(nonzero), len(with_cb), len(guarded)) == (34, 18, 11)
    assert [(r['index'], r['code'], r['callback']) for r in nonzero_cb] == [
        (40, '0x000100a0', '0x00025d30'), (41, '0x000100a1', '0x00025d30')]
    assert all(r['code'] != '0x0000003a' for r in nonzero)
    result = {
        'scope': 'Saved table-code flow through 0x25efc callback to conditional 0x260f4 GUI queue send',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'rows': rows,
        'counts': {'working': len(working), 'nonzero_saved_code': len(nonzero),
                   'zero_saved_code': len(working)-len(nonzero), 'nonzero_callback': len(with_cb),
                   'nonzero_guard': len(guarded), 'nonzero_code_and_callback_rows': nonzero_cb},
        'local_flow': [
            '0x25fb0/b8 copies saved row+4 code to caller-local sp[0] before optional callback.',
            '0x266f4 passes r5, the input-packet pointer, in r0 to a nonzero row callback; r0 is not the local output buffer.',
            '0x25fc4/cc copies 0x1c bytes from the local stack buffer to r6 destination.',
            '0x260c8/d0 rejects a zero first word before the 0x260f4 GUI queue send.'
        ],
        'limits': [
            'The callback could still affect the local output via alias, preserved register, global state, or unusual stack access; no full interprocedural exclusion is claimed.',
            'Guard callback side effects and live RAM table changes are not excluded.',
            'An eligible nonzero saved row is not proof its packet matches, passes guard, and is sent at runtime.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('62 rows: 34 nonzero codes, 18 callbacks, 11 guards; only rows 40/41 have nonzero code+callback')


if __name__ == '__main__':
    main()
