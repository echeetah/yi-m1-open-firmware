#!/usr/bin/env python3
"""Bounded audit of the zero-slot a4364(5) path inside a4f1c."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    windows = {
        'other_fork': im.disasm(0xdb568, 0xdb570),
        'other_fork_tail': im.disasm(0xf48c, 0xf494),
        'slot_branch': im.disasm(0xa4954, 0xa49a0),
        'slot_init': im.disasm(0xa4364, 0xa43ec),
        'argument_shuffle': im.disasm(0x322414, 0x322420),
        'small_clear_front': im.disasm(0x18df70, 0x18df8c),
        'small_clear_tail': im.disasm(0x18dfe8, 0x18e000),
        'slot_test': im.disasm(0x32015c, 0x320168),
        'source_read': im.disasm(0x2fa30, 0x2fa4c),
        'source_return': im.disasm(0x2ea7c, 0x2ea84),
        'stack_extract': im.disasm(0x338ff4, 0x339000),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0xdb568: ('ldr', 'r1, [pc, #0x2b4]'),
        0xdb56c: ('b', '#0xf48c'),
        0xf48c: ('ldrb', 'r0, [r1]'),
        0xf490: ('bx', 'lr'),
        0xa495c: ('ldr', 'r7, [pc, #-0x4d4]'),
        0xa4964: ('ldr', 'r0, [r7, r6, lsl #2]'),
        0xa496c: ('cmp', 'r0, #0'),
        0xa4970: ('bne', '#0xa4980'),
        0xa4974: ('mov', 'r0, r6'),
        0xa4978: ('bl', '#0xa4364'),
        0xa497c: ('str', 'r0, [r7, r6, lsl #2]'),
        0xa4368: ('sub', 'sp, sp, #0x1c'),
        0xa436c: ('bl', '#0x322414'),
        0xa4370: ('mov', 'r1, #7'),
        0xa4374: ('bl', '#0x18df70'),
        0xa4378: ('ldr', 'r5, [pc, #0x110]'),
        0xa437c: ('cmp', 'r4, #1'),
        0xa4384: ('cmp', 'r4, #0'),
        0xa438c: ('bl', '#0x32015c'),
        0xa4390: ('bne', '#0xa43e8'),
        0xa4394: ('mov', 'r0, r4'),
        0xa4398: ('bl', '#0x2fa30'),
        0xa439c: ('b', '#0xa43cc'),
        0xa43b0: ('bl', '#0x338ff4'),
        0xa43cc: ('ldr', 'r2, [pc, #0xc0]'),
        0xa43d0: ('ldr', 'r1, [r2, r4, lsl #2]'),
        0xa43d4: ('ldr', 'r2, [pc, #0xbc]'),
        0xa43dc: ('ldr', 'r1, [r2, r4, lsl #2]'),
        0xa43e4: ('str', 'r0, [r5, r4, lsl #2]'),
        0x322414: ('mov', 'r4, r0'),
        0x322418: ('mov', 'r0, sp'),
        0x18df70: ('subs', 'r1, r1, #0xc'),
        0x18df74: ('mov', 'r2, #0'),
        0x18df78: ('blo', '#0x18dfe8'),
        0x18dfe8: ('adds', 'r1, r1, #0xc'),
        0x18dff0: ('str', 'r2, [r0], #4'),
        0x18dff4: ('subs', 'r1, r1, #1'),
        0x18dff8: ('bne', '#0x18dff0'),
        0x32015c: ('ldr', 'r0, [r5, r4, lsl #2]'),
        0x320160: ('cmp', 'r0, #0'),
        0x2fa34: ('ldr', 'r3, [pc, #0x154]'),
        0x2fa38: ('ldr', 'r2, [r3]'),
        0x2fa44: ('ldrne', 'r0, [r0, ip]'),
        0x2fa48: ('b', '#0x2ea7c'),
        0x2ea7c: ('moveq', 'r0, #0'),
        0x338ff4: ('ldrb', 'r1, [sp, #5]'),
    }
    for addr, want in expected.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == want, (hex(addr), row, want)
    for addr, val in [(0xdb568, '0xc14c9471'), (0xa495c, '0xc14107dc'), (0xa4378, '0xc14107dc'),
                      (0xa43cc, '0x00530274'), (0xa43d4, '0xc140f8d4'),
                      (0x2fa34, '0xc1410934')]:
        assert rows[addr]['literal']['u32'] == val
    slot = 0xc14107dc + 5 * 4
    assert slot == 0xc14107f0
    local_clear_size = 7 * 4
    assert local_clear_size == 0x1c
    prior = out.parent / 'mode5-guard-property-dispatch-271-v1.json'
    result = {
        'scope': 'a4954 group 5, input slot c14107f0=0, ordinary stack and normal returns',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'slot_address': hex(slot), 'local_clear_bytes': local_clear_size,
        'windows': windows,
        'derived': {
            'entry': 'a4974 passes group 5 to a4364, which stores group in r4 and passes its 0x1c-byte local stack to 18df70 with count 7 words',
            'zero_test': 'a438c -> 32015c reads same slot=0 and leaves EQ, so a4390 BNE is not taken',
            'reader': '2fa30(5) only reads c1410934-dependent memory and returns through 2ea7c',
            'destination': 'a43e4 and a497c both store only to c14107dc+5*4=c14107f0; 18df70 writes only local stack',
            'noninterference': 'this synchronous zero-slot initialization does not store to c1401178 under valid stack and no runtime alias/corruption',
            'other_fork': 'db568 -> f48c only reads byte c14c9471 and returns; thus both b16ec first-stage branches lack a selected synchronous store to preference under the stated conditions',
            'limits': 'does not cover other b16ec callees, concurrent writes, stale or mutated descriptor tables, or boot persistence',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
