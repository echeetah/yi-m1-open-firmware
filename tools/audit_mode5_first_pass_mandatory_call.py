#!/usr/bin/env python3
"""Read-only proof that the late-guard first pass invokes the USB helper."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xb177c: ('bl', '#0xa295c'),
    0xa295c: ('str', 'lr, [sp, #-4]!'),
    0xa2974: ('bl', '#0xa2568'),
    0xa2978: ('cmn', 'r0, #1'),
    0xa297c: ('beq', '#0xa298c'),
    0xa2980: ('mov', 'r0, sp'),
    0xa2984: ('bl', '#0xa26dc'),
    0xa2988: ('mov', 'r0, #0'),
    0xa298c: ('b', '#0x251e0'),
    0xa2568: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0xa2598: ('ldr', 'r0, [pc, #0x340]'),
    0xa259c: ('bl', '#0xf09f8'),
    0xa25a0: ('bl', '#0x109e5c'),
    0xa25dc: ('ldr', 'r0, [pc, #0x300]'),
    0xa25e4: ('bl', '#0x109e5c'),
    0xa26d0: ('mov', 'r0, #0'),
    0xa26d4: ('add', 'sp, sp, #0x3c'),
    0xa26d8: ('pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    0xa26dc: ('push', '{r0, r1, r2, r4, r5, r6, r7, sl, lr}'),
    0xa2734: ('bl', '#0x35648'),
    0x35648: ('ldr', 'r1, [pc, #0x884]'),
    0x3564c: ('b', '#0xf48c'),
    0xf48c: ('ldrb', 'r0, [r1]'),
    0xa2738: ('cmp', 'r0, #1'),
    0xa273c: ('bne', '#0xa2770'),
    0xa2740: ('bl', '#0xb16d4'),
    0xa2770: ('bl', '#0x14dea4'),
    0x14dea4: ('ldr', 'r0, [r4]'),
    0x14dea8: ('cmp', 'r0, #0'),
    0xa2774: ('beq', '#0xa27c8'),
    0xa2790: ('bl', '#0xb16d4'),
    0xa28b4: ('ldr', 'r1, [pc, #0x68]'),
    0xa28b8: ('strb', 'r0, [r1, #0x33]'),
    0xa28c0: ('pop', '{r0, r1, r2, r4, r5, r6, r7, sl, pc}'),
    0xb16d4: ('str', 'lr, [sp, #-4]!'),
    0xb16d8: ('bl', '#0xb1690'),
    0xb16dc: ('bl', '#0x191468'),
    0xb16e0: ('movne', 'r0, #3'),
    0xb16e4: ('blne', '#0x2fe23c'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = {}
    for addr, wanted in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(addr), row, wanted)
        rows[f'0x{addr:08x}'] = row
    assert rows['0x000a28b4']['literal']['u32'] == '0xc140116c'
    assert rows['0x00035648']['literal']['u32'] == '0xc150b2ce'
    assert im.disasm(0xa26e0, 0xa26e4)[0]['literal']['u32'] == '0xc09b34d0'
    assert im.u32(0xc09b34d0) == 1
    assert rows['0x000a2598']['literal']['u32'] == '0x0b030002'
    assert rows['0x000a25dc']['literal']['u32'] == '0x0c030002'
    a2568 = im.disasm(0xa2568, 0xa26dc)
    returns = [row['vma'] for row in a2568
               if (row['mnemonic'] == 'pop' and 'pc' in row['operands'])
               or row['mnemonic'] == 'bx'
               or (row['mnemonic'] in ('mov','ldr') and row['operands'].startswith('pc'))]
    assert returns == ['0x000a26d8'], returns
    evidence = {
        'scope': 'normal return of a2568 and direct A32 first-pass control flow',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'a2568_direct_return_sites': returns,
        'deduction': 'a2568 returns r0=0 at its sole direct return; a295c cmn r0,#1 cannot take beq, therefore bl a26dc is mandatory on normal return',
        'a2568_request_templates': ['0x0b030002', '0x0c030002'],
        'conditional_usb_helper_sites': ['0x000a2740', '0x000a2790'],
        'second_site_guard_initial_word': {'address': '0xc09b34d0', 'data_initializer': 1},
        'direct_a26dc_store_to_c140116c': {'pc': '0x000a28b8', 'offset': '0x33', 'target': '0xc140119f'},
        'limits': [
            'Calls inside a2568 can fail to return or have undocumented side effects.',
            'The two calls to b16d4 inside a26dc are conditional, not both guaranteed.',
            'This does not prove preservation of c1401178 or USB controller/handle state.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'a2568_return_sites': returns}))


if __name__ == '__main__':
    main()
