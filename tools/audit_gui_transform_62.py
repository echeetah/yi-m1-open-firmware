#!/usr/bin/env python3
"""Read-only A32 check of direct event-word rewrite in GUI transformer 0x14df54."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x14df5c: ('mov', 'r5, r0'),
    0x14df6c: ('ldr', 'r0, [r5]'),
    0x14df7c: ('bl', '#0x14e510'),
    0x14e510: ('mov', 'r1, #1'),
    0x14e514: ('strb', 'r1, [r2]'),
    0x14df80: ('subs', 'r1, r0, #0x10'),
    0x14df84: ('beq', '#0x14e38c'),
    0x14df88: ('subs', 'r1, r1, #0x49'),
    0x14df8c: ('beq', '#0x14e29c'),
    0x14df94: ('subs', 'r1, r1, #9'),
    0x14df98: ('beq', '#0x14e2b8'),
    0x14e29c: ('mov', 'r0, #0'),
    0x14e2a4: ('ldr', 'r0, [pc, #0x238]'),
    0x14e2a8: ('str', 'r0, [r5]'),
    0x14e2b8: ('bl', '#0x1497ec'),
    0x14e2bc: ('ldr', 'r1, [sp, #0x68]'),
    0x14e2c0: ('ldr', 'r1, [r1, #4]'),
    0x14e2c4: ('ldrh', 'r1, [r1]'),
    0x14e2c8: ('cmp', 'r1, #9'),
    0x14e2cc: ('bne', '#0x14e2fc'),
    0x14e2d4: ('ldrne', 'r0, [r0, #0x184]'),
    0x14e2e8: ('mov', 'r0, #1'),
    0x14e2ec: ('bl', '#0x1311d8'),
    0x14e2f4: ('bl', '#0x144428'),
    0x14e3a4: ('add', 'sp, sp, #0x70'),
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
    assert image.disasm(0x14e2a4, 0x14e2a8)[0]['literal']['u32'] == '0x000200c0'
    direct_stores = [r for r in image.disasm(0x14df54, 0x14e3a8)
                     if r['mnemonic'].startswith(('str', 'stm')) and r['operands'].endswith('[r5]')]
    assert [r['vma'] for r in direct_stores] == ['0x0014e2a8']
    branches = {}
    for value in (0, 0x59, 0x62):
        after10 = (value - 0x10) & 0xffffffff
        after49 = (after10 - 0x49) & 0xffffffff
        after9 = (after49 - 9) & 0xffffffff
        branches[f'0x{value:08x}'] = {
            'after_0x10': f'0x{after10:08x}',
            'after_0x49': f'0x{after49:08x}',
            'after_9': f'0x{after9:08x}',
            'first_matched_branch': ('0x14e29c' if after49 == 0 else
                                     '0x14e2b8' if after9 == 0 else 'none_in_first_three')
        }
    assert branches['0x00000059']['first_matched_branch'] == '0x14e29c'
    assert branches['0x00000062']['first_matched_branch'] == '0x14e2b8'
    result = {
        'scope': 'Direct rewrite of the input event word by 0x14df54 for codes 0x59 and 0x62',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'direct_stores_to_r5_word': direct_stores,
        'branch_arithmetic': branches,
        'limitations': [
            'This scans direct stores in the shown function body; callees and the subsequent five GUI handlers can have alias effects.',
            'It assumes the input word is unchanged through 0x14e510, which visibly writes a separate byte but does not prove all hidden effects.',
            'An incoming 0x62 does not prove queue delivery or final callback code on a live camera.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; one direct event-word store; code 0x62 takes 0x14e2b8')


if __name__ == '__main__':
    main()
