#!/usr/bin/env python3
"""Bounded read-only audit of NAND spare-byte to RAM map reconstruction."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xc338: ('strb', 'r1, [r0, #0x202]', None),
    0xc340: ('strb', 'r3, [r0, #0x203]', None),
    0xc360: ('ldr', 'r2, [pc, #-0x2e4]', '0xc14deddc'),
    0xc3dc: ('ldr', 'r1, [pc, #-0x360]', '0xc14deddc'),
    0xc3e4: ('strh', 'sb, [r0]', None),
    0x77a8: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}', None),
    0x77bc: ('ldr', 'sl, [pc, #0xa54]', '0xc14ded20'),
    0x787c: ('ldr', 'r0, [pc, #0x9a8]', '0xc14deddc'),
    0x7874: ('ldr', 'r0, [pc, #0x998]', '0x0000fffd'),
    0x7878: ('add', 'r3, r0, #2', None),
    0x7884: ('strh', 'r3, [r2, r0]', None),
    0x788c: ('cmp', 'r1, #0x3e8', None),
    0x7844: ('ldr', 'r0, [pc, #0x9d8]', '0xc09b0040'),
    0x7848: ('add', 'r1, sl, #0x8a0', None),
    0x784c: ('str', 'r1, [r0]', None),
    0x78f8: ('bl', '#0x747c', None),
    0x7914: ('bl', '#0x723c', None),
    0x7b34: ('mov', 'r0, r2', None),
    0x7b38: ('bl', '#0x6870', None),
    0x7b54: ('ldrb', 'r1, [r0]', None),
    0x7b58: ('lsl', 'r8, sb, r1', None),
    0x7b60: ('str', 'r8, [sp, #0x24]', None),
    0x7b68: ('mov', 'r2, #0x30', None),
    0x7b78: ('strh', 'r2, [fp, #0x16]', None),
    0x7b7c: ('mov', 'r0, r8', None),
    0x7b80: ('bl', '#0x60f4', None),
    0x7bfc: ('ldr', 'r0, [sp, #0x24]', None),
    0x7c04: ('str', 'r0, [r2, r7, lsl #2]', None),
    0x7cd8: ('ldr', 'r3, [r0, r2, lsl #2]', None),
    0x7cf8: ('lsr', 'r1, r3, r1', None),
    0x7cfc: ('strh', 'r1, [sp, #0x18]', None),
    0x7d00: ('ldr', 'r1, [pc, #0x51c]', '0xc09b0040'),
    0x7d08: ('ldr', 'r0, [r1]', None),
    0x7d10: ('bl', '#0x63c8', None),
    0x7d70: ('cmp', 'r0, #0', None),
    0x7d74: ('bne', '#0x7ebc', None),
    0x7d78: ('ldrh', 'r0, [sp, #0x18]', None),
    0x7d80: ('strh', 'r0, [sp, #0x16]', None),
    0x7d90: ('ldr', 'r2, [r0]', None),
    0x7d9c: ('ldrb', 'r1, [r2, #0x202]', None),
    0x7da0: ('ldrb', 'r2, [r2, #0x203]', None),
    0x7da8: ('orr', 'r2, r2, r1, lsl #8', None),
    0x7dd4: ('bhs', '#0x7ea4', None),
    0x7df0: ('blt', '#0x7ea4', None),
    0x7dfc: ('bge', '#0x7ea4', None),
    0x7e00: ('ldr', 'r0, [pc, #0x424]', '0xc14deddc'),
    0x7e08: ('ldrh', 'r3, [r0, r2]', None),
    0x7e0c: ('ldr', 'r0, [pc, #0x400]', '0x0000fffd'),
    0x7e10: ('add', 'r1, r0, #2', None),
    0x7e14: ('cmp', 'r3, r1', None),
    0x7e1c: ('ldreq', 'r1, [pc, #0x408]', '0xc14deddc'),
    0x7e24: ('strheq', 'r0, [r1, r2]', None),
    0x63c8: ('str', 'lr, [sp, #-4]!', None),
    0x63cc: ('mov', 'r2, #0x208', None),
    0x63d4: ('mov', 'r0, #0', None),
    0x63d8: ('bl', '#0x5f34', None),
    0x63dc: ('ldr', 'r1, [pc, #0xb4c]', '0x21801042'),
    0x63e0: ('ldrh', 'r0, [r1]', None),
    0x9330: ('mov', 'r0, #1', None),
    0x9334: ('b', '#0x9b60', None),
    0x9b5c: ('mov', 'r0, #0', None),
    0x9b60: ('bl', '#0x77a8', None),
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
    assert 0xc14deddc == im.u32(0x822c) == im.u32(0xafdc) == im.u32(0xc084)
    assert 0xc14ded20 + 0x8a0 == 0xc14df5c0 != 0x5ffe0000
    calls = im.branch_candidates([0x77a8])['0x000077a8']
    assert [r['vma'] for r in calls] == ['0x00009b60']
    result = {
        'scope': 'conditional main-runtime NAND spare-byte scan to c14deddc map reconstruction',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'direct_a32_callers_77a8': calls,
        'correspondence': {
            'writer_high_low': 'c338/c340 store logical index high/low to first chunk +0x202/+0x203',
            'reader_high_low': '7d9c/7da0/7da8 read same offsets and reconstruct logical index',
            'scan_buffer': '7844-4c initially points c09b0040 to c14ded20+0x8a0=c14df5c0, not 5ffe0000; retaining this pointer through calls is conditional',
            'physical_index': '7b58 row=sb<<shift, queued to 7cd8; 7cf8/7cfc/7d80 reduce row to block index',
            'map_update': '7e00/7e08/7e14/7e24 write physical index to c14deddc[logical] only when current entry is 0xffff and preceding gates pass',
        },
        'limits': [
            'This is a conditional main-runtime reconstruction path; it is not proven to run before f5508 or on a cold boot.',
            'The transport beneath 63c8/5f34, controller success, page persistence and exact physical row were not observed.',
            'The scan does not show any copy from the mapped NAND page to 0x5ffe0000.',
            'No firmware execution or camera access was performed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
