#!/usr/bin/env python3
"""Read-only branch audit: 2d818 may re-enter a295c in the second pass."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xb17f0: ('bl', '#0xa2c48'),
    0xb17f4: ('bl', '#0x2d818'),
    0xb17f8: ('bl', '#0x2d808'),
    0xb17fc: ('bl', '#0x32e80'),
    0x2d818: ('str', 'lr, [sp, #-4]!'),
    0x2d81c: ('bl', '#0x2b450'),
    0x2d820: ('bl', '#0x67e50'),
    0x2d824: ('bne', '#0x2d838'),
    0x2d828: ('bl', '#0xa295c'),
    0x2d82c: ('bl', '#0xa48f8'),
    0x2d830: ('bl', '#0x32e80'),
    0x2d834: ('pop', '{pc}'),
    0x2d838: ('bl', '#0x3cf970'),
    0x2d844: ('strls', 'r0, [r1, #4]'),
    0x2d848: ('pop', '{pc}'),
    0x2b454: ('ldr', 'r1, [pc, #0x610]'),
    0x2b458: ('ldr', 'r0, [r1]'),
    0x2b45c: ('ldr', 'r1, [pc, #0x888]'),
    0x2b460: ('bl', '#0x61180'),
    0x61180: ('sub', 'r0, r0, #1'),
    0x61184: ('str', 'r0, [r1]'),
    0x67e50: ('str', 'lr, [sp, #-4]!'),
    0x67e54: ('bl', '#0x2b224'),
    0x67e58: ('cmn', 'r0, #2'),
    0x67e5c: ('pop', '{pc}'),
    0x2b224: ('ldr', 'r1, [pc, #-0x6cc]'),
    0x2b228: ('ldr', 'r0, [r1]'),
    0xa2974: ('bl', '#0xa2568'),
    0xa2984: ('bl', '#0xa26dc'),
    0xa28bc: ('str', 'r7, [r4]'),
    0x2d808: ('ldr', 'r1, [pc, #0x21c]'),
    0x2d810: ('strb', 'r0, [r1, #0xd1]'),
    0x2d814: ('b', '#0xa8aa8'),
}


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
    assert rows['0x0002b454']['literal']['u32'] == '0xc1409420'
    assert rows['0x0002b45c']['literal']['u32'] == '0xc1409424'
    assert rows['0x0002b224']['literal']['u32'] == '0xc1409898'
    assert rows['0x0002d808']['literal']['u32'] == '0xc1401074'
    assert im.disasm(0xa26e0, 0xa26e4)[0]['literal']['u32'] == '0xc09b34d0'
    route = []
    for status in (0xfffffffe, 0xa1b2c3d4, 1, 0):
        eq = ((status + 2) & 0xffffffff) == 0
        route.append({'status_u32': f'0x{status:08x}',
                      'cmn_eq': eq,
                      'second_pass_a295c_call': eq,
                      'second_pass_direct_32e80_calls_including_b17fc': 2 if eq else 1})
    assert route[0]['second_pass_a295c_call']
    assert all(not row['second_pass_a295c_call'] for row in route[1:])
    evidence = {
        'scope': 'direct A32 second-pass branch after b17f0, under normal returns and stable status at the read',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'status_cases': route,
        'deduction': '2d818 re-enters a295c exactly when 2b224 reads c1409898 as -2; on normal return this repeats mandatory a26dc and its flag clear',
        'limits': [
            'The runtime status at the second pass is unknown; known static writers do not establish its timing here.',
            '2b450 first modifies c1409424, and other callees or IRQ may change status before 2b224 reads it.',
            'The count of direct 32e80 calls does not include possible calls hidden in other callees.',
            'This does not prove c1401178 survives or backend 5 executes.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'reentry_status': '0xfffffffe'}))


if __name__ == '__main__':
    main()
