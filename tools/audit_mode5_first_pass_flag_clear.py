#!/usr/bin/env python3
"""Read-only A32 proof of the a26dc flag clear and handle snapshot."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xa26dc: ('push', '{r0, r1, r2, r4, r5, r6, r7, sl, lr}'),
    0xa26e0: ('ldr', 'r4, [pc, #0x248]'),
    0xa272c: ('mov', 'r7, #0'),
    0xa2770: ('bl', '#0x14dea4'),
    0x14dea4: ('ldr', 'r0, [r4]'),
    0x14dea8: ('cmp', 'r0, #0'),
    0xa2774: ('beq', '#0xa27c8'),
    0xa2778: ('mov', 'r0, r7'),
    0xa277c: ('mov', 'ip, r7'),
    0xa2780: ('stm', 'sp, {r0, r7, ip}'),
    0xa2784: ('ldr', 'r2, [pc, #0x1ac]'),
    0xa2788: ('bl', '#0xe150'),
    0xe150: ('ldr', 'r0, [r2]'),
    0xe154: ('mov', 'r1, sp'),
    0xa278c: ('bl', '#0x195b98'),
    0x195b9c: ('mov', 'r6, r1'),
    0x195bec: ('ldr', 'r0, [r5, #0x14]'),
    0x195bf0: ('str', 'r0, [r6, #8]'),
    0xa2790: ('bl', '#0xb16d4'),
    0xa28b4: ('ldr', 'r1, [pc, #0x68]'),
    0xa28b8: ('strb', 'r0, [r1, #0x33]'),
    0xa28bc: ('str', 'r7, [r4]'),
    0xa28c0: ('pop', '{r0, r1, r2, r4, r5, r6, r7, sl, pc}'),
    0xa2c48: ('str', 'lr, [sp, #-4]!'),
    0xa2c64: ('bl', '#0xa299c'),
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
    assert rows['0x000a26e0']['literal']['u32'] == '0xc09b34d0'
    assert rows['0x000a2784']['literal']['u32'] == '0xc140e644'
    assert rows['0x000a28b4']['literal']['u32'] == '0xc140116c'
    assert im.u32(0xc09b34d0) == 1

    body = im.disasm(0xa26dc, 0xa28c4)
    local_branches = [row for row in body if row['mnemonic'] in ('b', 'beq', 'bne')]
    assert all(row['operands'].startswith('#0x') and
               0xa26dc <= int(row['operands'][1:], 16) <= 0xa28c0
               for row in local_branches)
    assert all(int(row['operands'][1:], 16) > int(row['vma'], 16)
               for row in local_branches)
    direct_returns = [row['vma'] for row in body
                      if row['mnemonic'] == 'bx' or
                      (row['mnemonic'] == 'pop' and 'pc' in row['operands']) or
                      (row['mnemonic'] in ('mov', 'ldr') and row['operands'].startswith('pc'))]
    assert direct_returns == ['0x000a28c0'], direct_returns
    writes_r7 = [row for row in body if row['mnemonic'].startswith(('mov', 'ldr', 'add', 'sub', 'and', 'orr', 'eor'))
                 and row['operands'].startswith('r7,')]
    assert [row['vma'] for row in writes_r7] == ['0x000a272c'], writes_r7

    evidence = {
        'scope': 'direct A32 control flow in a26dc on normal ABI-conforming returns; no runtime execution',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'local_forward_branches': local_branches,
        'direct_returns': direct_returns,
        'c09b34d0_data_initializer': 1,
        'deduction': 'a26dc loads c09b34d0 into r4 and sets r7=0; all direct local branches converge before str r7,[r4] then the sole direct return',
        'handle_snapshot': 'when c09b34d0 is nonzero, e150 loads [c140e644], then 195b98 copies entry+0x14 to stack+8 before the second b16d4 call',
        'direct_preference_store': 'a28b8 writes c140116c+0x33=c140119f, not c1401178',
        'limits': [
            'Callees may have side effects, fail to return, or violate register-preservation assumptions.',
            'Interrupts or other runtime writers may change c09b34d0 after this normal return.',
            'A first-pass flag clear does not prove preference c1401178 survives or backend 5 executes.',
            'Exact literal search is not a complete writer census for computed or aliased addresses.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'local_branches': len(local_branches), 'direct_returns': direct_returns}))


if __name__ == '__main__':
    main()
