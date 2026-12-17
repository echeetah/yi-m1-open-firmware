#!/usr/bin/env python3
"""Read-only A32 check of r5 preservation in the first late-guard pass."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xb17c0: ('mov', 'r0, #0'),
    0xb17c4: ('bl', '#0x38858'),
    0xb17c8: ('b', '#0xb1830'),
    0xa295c: ('str', 'lr, [sp, #-4]!'),
    0xa2960: ('bl', '#0x3fd6d4'),
    0xa296c: ('bl', '#0x18dbb0'),
    0xa2974: ('bl', '#0xa2568'),
    0xa2984: ('bl', '#0xa26dc'),
    0xa298c: ('b', '#0x251e0'),
    0x3fd6d4: ('sub', 'sp, sp, #0x1c'),
    0x3fd6dc: ('mov', 'pc, lr'),
    0xa2568: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0xa26d8: ('pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    0xa26dc: ('push', '{r0, r1, r2, r4, r5, r6, r7, sl, lr}'),
    0xa28c0: ('pop', '{r0, r1, r2, r4, r5, r6, r7, sl, pc}'),
    0x251e0: ('add', 'sp, sp, #0x1c'),
    0x251e4: ('pop', '{pc}'),
    0x18dc04: ('stmdb', 'sp!, {r5}'),
    0x18dc30: ('ldm', 'sp!, {r5}'),
    0x18dcb0: ('push', '{r5, r6}'),
    0x18dce4: ('pop', '{r5, r6}'),
    0x18dd1c: ('push', '{r5, r6}'),
    0x18dd50: ('pop', '{r5, r6}'),
    0x18dd88: ('push', '{r5, r6}'),
    0x18ddbc: ('pop', '{r5, r6}'),
    0x33d64: ('push', '{r4, r5, lr}'),
    0x33e00: ('b', '#0x24c4c'),
    0x24c50: ('pop', '{r4, r5, pc}'),
    0x38858: ('b', '#0x1165e0'),
    0x1165e0: ('b', '#0x38788'),
    0x38788: ('push', '{r4, lr}'),
    0x38790: ('subs', 'r0, r0, #1'),
    0x38794: ('blo', '#0x387b8'),
    0x387c8: ('bl', '#0x2151ec'),
    0x387cc: ('bl', '#0x38954'),
    0x387f0: ('bl', '#0x2152d8'),
    0x387f4: ('b', '#0x107c0'),
    0x107c4: ('pop', '{r4, pc}'),
    0x2151ec: ('push', '{r4, r5, lr}'),
    0x21528c: ('popeq', '{r4, r5, pc}'),
    0x2152d4: ('pop', '{r4, r5, pc}'),
    0x2152d8: ('push', '{r4, r5, lr}'),
    0x2153b4: ('pop', '{r4, r5, pc}'),
    0x38954: ('mvn', 'r0, r0'),
    0x38964: ('mov', 'pc, lr'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = {}
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row, expected)
        rows[f'0x{addr:08x}'] = row
    assert im.disasm(0xb1784, 0xb1788)[0]['operands'] == '#0xf6e48'
    assert im.disasm(0xb1788, 0xb178c)[0]['operands'] == '#0xb17b8'
    assert im.disasm(0xb17bc, 0xb17c0)[0]['operands'] == '#0x33d64'
    # Local dynamic-r5 writes in the selected copy helper are paired with
    # stack saves/restores; selected callees have their own r5 save frames.
    evidence = {
        'scope': 'r5 preservation on the selected first-pass path under normal callee returns',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'route': [
            'a295c→a2568/optional a26dc→251e0: outer callees restore r5',
            '18dbb0 saves r5 around each word-copy variant that uses it',
            '33d64→24c50 restores r5',
            '38858(r0=0)→1165e0→38788→2151ec/38954/2152d8→107c0: no unpaired r5 write in shown path',
            'b17c8→b1830 therefore sees r5=0 from b1744 unless other asynchronous effects intervene',
        ],
        'limits': [
            'This checks selected A32 paths, not all possible abnormal exits or interrupts.',
            'It does not establish that called functions preserve c1401178 or the USB handle.',
            'The predicate c14e11ca!=0 and runtime hardware responses remain unmeasured.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS)}))


if __name__ == '__main__':
    main()
