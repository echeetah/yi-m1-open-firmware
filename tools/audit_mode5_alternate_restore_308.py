#!/usr/bin/env python3
"""Bounded read-only audit of three alternate config-to-runtime byte copies."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x19490: ('push', '{r0, r4, r5, r6, r7, lr}', None),
    0x1959c: ('ldr', 'r0, [pc, #0x484]', '0xc14038e4'),
    0x195ac: ('ldrb', 'r0, [r0, #0x1cc]', None),
    0x195b0: ('ldr', 'r1, [pc, #0x478]', '0xc140116c'),
    0x195b4: ('strb', 'r0, [r1, #0xc]', None),
    0x1962c: ('bl', '#0x19490', None),
    0x1d500: ('mov', 'r0, r6', None),
    0x1d504: ('bl', '#0x19610', None),
    0x1d508: ('b', '#0x1d5ac', None),
    0x8d9a4: ('push', '{r4, r5, r6, lr}', None),
    0x8daa4: ('ldr', 'r0, [pc, #0x9d4]', '0xc14038e4'),
    0x8dab4: ('ldrb', 'r0, [r0, #0x1cc]', None),
    0x8dab8: ('ldr', 'r4, [pc, #0x9c8]', '0xc140116c'),
    0x8dac0: ('strb', 'r0, [r4, #0xc]', None),
    0x1d238: ('mov', 'r0, r6', None),
    0x1d23c: ('bl', '#0x8d9a4', None),
    0x1d240: ('b', '#0x1d5ac', None),
    0x8e778: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}', None),
    0x8e870: ('ldr', 'r0, [pc, #-0x3f8]', '0xc14038e4'),
    0x8e880: ('ldrb', 'r2, [r0, #0x1cc]', None),
    0x8e884: ('ldr', 'r1, [pc, #-0x404]', '0xc140116c'),
    0x8e888: ('strb', 'r2, [r1, #0xc]', None),
    0x8f14c: ('bl', '#0x8e778', None),
    0x1d25c: ('mov', 'r0, r6', None),
    0x1d260: ('bl', '#0xb1c28', None),
    0x1d264: ('b', '#0x1d5ac', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    anchors = {}
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == literal, (hex(pc), row)
        anchors[hex(pc)] = row
    intervals = [(0x195ac, 0x195b8), (0x8dab4, 0x8dac4), (0x8e880, 0x8e88c)]
    for start, end in intervals:
        rows = im.disasm(start, end)
        assert all(not r['mnemonic'].startswith('bl') and
                   not (r['mnemonic'].startswith('b') and r['operands'].startswith('#'))
                   for r in rows), (hex(start), rows)
    assert 0xc14038e4 + 0x1cc == 0xc1403ab0
    assert 0xc140116c + 0xc == 0xc1401178
    targets = [0x19490, 0x19610, 0x8d9a4, 0x8e778, 0x8ed3c]
    branches = im.branch_candidates(targets)
    callers = {hex(t): [r['vma'] for r in branches[f'0x{t:08x}']] for t in targets}
    assert callers['0x19490'] == ['0x0001962c']
    assert callers['0x19610'] == ['0x0001d504']
    assert callers['0x8e778'] == ['0x0008f14c']
    assert '0x0001d23c' in callers['0x8d9a4']
    result = {
        'scope': 'three direct alternate copies from config+0x1cc to runtime c1401178 and their direct caller context',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'copy_intervals_without_inline_call_or_branch': [[hex(a), hex(b)] for a, b in intervals],
        'direct_a32_callers': callers,
        'findings': [
            '195ac-195b4, 8dab4-8dac0 and 8e880-8e888 each copy config byte to c1401178 without an inline b4ddc call or branch between load and store.',
            '1d23c dispatches to 8d9a4, 1d504 dispatches to 19610->19490, whereas the known ca04 case 1d260 dispatches to b1c28 and branches around those adjacent cases.',
            '8e778 is directly called at 8f14c inside a larger function; this audit does not classify all callers of that enclosing function.',
        ],
        'limits': [
            'Earlier calls in the enclosing functions might validate or change config; no claim of globally unvalidated data is made.',
            'This is not a complete alias or indirect-call census, and it does not prove startup execution of any alternate copy.',
            'The ca04 branch can still reach other writers transitively through b1c28 or asynchronous tasks.',
            'No firmware or camera execution was performed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
