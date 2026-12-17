#!/usr/bin/env python3
"""Prove the first conditional NAND-program data copy covers shadow byte +0x1cc."""

import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0xf550c: ('ldr', 'r0, [pc, #0x1ac]'),
    0xf5510: ('ldr', 'r1, [pc, #0x1bc]'),
    0xf5514: ('str', 'r1, [r0]'),
    0xf48dc: ('ldr', 'r0, [pc, #0x3bc]'),
    0xf48e0: ('ldr', 'r1, [r0]'),
    0xf48e4: ('mov', 'r0, #0'),
    0xf48e8: ('bl', '#0xf4788'),
    0xf47c8: ('add', 'r2, sp, #8'),
    0xf47cc: ('ldm', 'r2, {r0, r1, r3}'),
    0xf47d0: ('mov', 'r2, r5'),
    0xf47d4: ('bl', '#0x312278'),
    0x31227c: ('ldr', 'r4, [sp, #8]'),
    0x312280: ('mov', 'ip, r2'),
    0x312284: ('mov', 'r2, r3'),
    0x312288: ('mov', 'r3, ip'),
    0x31228c: ('bl', '#0x313310'),
    0x313370: ('bl', '#0x233364'),
    0x235210: ('bl', '#0x2359f8'),
    0x235a68: ('cmp', 'r7, #0'),
    0x235a70: ('mov', 'r2, r6'),
    0x235a74: ('mov', 'r1, r5'),
    0x235a78: ('mov', 'r0, r4'),
    0x235a7c: ('bl', '#0xc234'),
    0xc234: ('push', '{r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0xc238: ('sub', 'sp, sp, #0x10'),
    0xc248: ('mov', 'sl, r1'),
    0xc278: ('cmp', 'sl, r0'),
    0xc280: ('tst', 'sl, #3'),
    0xc2a8: ('ldr', 'r5, [pc, #-0x240]'),
    0xc380: ('cmp', 'r0, #0'),
    0xc394: ('ldreq', 'r8, [sp, #0x10]'),
    0xc398: ('lsreq', 'r6, sl, #2'),
    0xc39c: ('beq', '#0xc42c'),
    0xc42c: ('mov', 'fp, #0'),
    0xc430: ('add', 'r7, fp, fp, lsl #6'),
    0xc434: ('ldr', 'r3, [r5]'),
    0xc438: ('mov', 'r2, #0x200'),
    0xc43c: ('cmp', 'r6, #0'),
    0xc440: ('beq', '#0xc458'),
    0xc444: ('mov', 'r1, r8'),
    0xc448: ('add', 'r0, r3, r7, lsl #3'),
    0xc44c: ('bl', '#0x18dbb0'),
    0xc450: ('add', 'r8, r8, #0x200'),
    0xc474: ('add', 'fp, fp, #1'),
    0xc478: ('cmp', 'fp, #4'),
    0xc47c: ('blt', '#0xc430'),
    0xc480: ('mov', 'r0, #0x80'),
    0xc484: ('ldr', 'r7, [pc, #0xcc]'),
    0xc48c: ('strh', 'r0, [r7, #0x10]'),
    0x18dbb0: ('push', '{r0, lr}'),
    0x18ddec: ('bx', 'lr'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = {}
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(a), row)
        rows[f'0x{a:08x}'] = row
    assert rows['0x000f48dc']['literal']['u32'] == '0xc1403d88'
    assert rows['0x000f550c']['literal']['u32'] == '0xc1403d88'
    assert rows['0x000f5510']['literal']['u32'] == '0x5ffe0000'
    assert rows['0x0000c2a8']['literal']['u32'] == '0xc09b0040'
    assert rows['0x0000c484']['literal']['u32'] == '0x21801000'
    assert im.u32(0xf56d4) == 0x5ffe0000
    selector_record = struct.unpack('<4I', im.read(0xc09b5884, 16))
    assert selector_record == (0, 0x68, 0, 0x40), selector_record
    assert (0x40 >> 2) == 0x10
    assert 0 <= 0x1cc < 0x200
    assert 0x5ffe0000 + 0x1cc == 0x5ffe01cc
    assert 0x21801000 + 0x10 == 0x21801010
    copy = im.disasm(0xc42c, 0xc480)
    copier = im.disasm(0x18dbb0, 0x18ddf0)
    assert [r['vma'] for r in copy if r['mnemonic'] == 'bl'] == ['0x0000c44c', '0x0000c460']
    assert not [r for r in copy if r['mnemonic'].startswith(('str', 'stm'))
                and r['vma'] != '0x0000c470']
    assert len(copier) == 144
    assert not [r for r in copier if r['mnemonic'] in ('bl', 'blx')]
    assert all(any(s in r['operands'] for s in ('[r0', 'r0!', 'sp!'))
               for r in copier if r['mnemonic'].startswith(('str', 'stm')))
    parent = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-169-v3.json'
    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-precopy-direct-outputs-253-v6.json'
    evidence = {
        'scope': 'conditional static path of selector 0x68 and partition 0 to first 512-byte source copy before NAND program command; not proof of successful NAND commit or boot restoration',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_carrier_169_sha256': sha(parent.read_bytes()),
        'prior_precopy_253_sha256': sha(predecessor.read_bytes()),
        'selector_zero_record': [f'0x{x:08x}' for x in selector_record],
        'anchors': rows,
        'first_copy_and_loop': copy,
        'copy_helper_body': copier,
        'static_arithmetic': {
            'length_argument': '0x40',
            'r6_when_successful': '0x40 >> 2 = 0x10',
            'source_at_fp_zero': '[c1403d88] = 0x5ffe0000 on the shown initialization path',
            'first_copy_bytes': '0x200',
            'preference_shadow_offset': '0x1cc < 0x200',
            'first_program_command': '0x80 -> MMIO 0x21801010',
        },
        'limitations': ['all early device, PTBL, NAND, and status gates are conditional',
                        'source buffer contents and device page buffer are runtime state',
                        'program command does not establish successful persistence or boot readback'],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
