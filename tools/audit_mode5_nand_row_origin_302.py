#!/usr/bin/env python3
"""Bounded read-only audit of the NAND row used by the mode-5 carrier write."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x6e64: ('ldr', 'r4, [pc, #0x108]', '0xc14ded20'),
    0x6e68: ('ldrb', 'r1, [r4, #0x84]', None),
    0x6e6c: ('ldr', 'r2, [pc, #0x104]', '0xc14c3abe'),
    0x6e94: ('ldr', 'r3, [pc, #0xe0]', '0xc14c3ac0'),
    0x6f80: ('ldrh', 'r5, [r4, #0x82]', None),
    0x6f88: ('ldrh', 'r6, [r6, r0]', None),
    0x6fe4: ('ldrh', 'fp, [r0, r6]', None),
    0x7034: ('strh', 'ip, [r0, r6]', None),
    0x7038: ('ldr', 'r0, [pc, #-0xf0]', '0xc14c7607'),
    0x7044: ('lsl', 'r0, r3, ip', None),
    0x7048: ('str', 'r0, [r4, #0x88]', None),
    0xc23c: ('ldr', 'r4, [pc, #0x310]', '0xc14de480'),
    0xc378: ('mov', 'r0, #0', None),
    0xc37c: ('bl', '#0x6e60', None),
    0xc380: ('cmp', 'r0, #0', None),
    0xc38c: ('ldreq', 'r0, [r4, #0x928]', None),
    0xc390: ('lsreq', 'sb, r0, r1', None),
    0xc394: ('ldreq', 'r8, [sp, #0x10]', None),
    0xc398: ('lsreq', 'r6, sl, #2', None),
    0xc438: ('mov', 'r2, #0x200', None),
    0xc44c: ('bl', '#0x18dbb0', None),
    0xc480: ('mov', 'r0, #0x80', None),
    0xc48c: ('strh', 'r0, [r7, #0x10]', None),
    0xc4a8: ('ldr', 'r0, [r4, #0x928]', None),
    0xc4b0: ('bl', '#0x60f4', None),
    0x60f4: ('ldr', 'ip, [pc, #0xe10]', '0xc14de480'),
    0x60f8: ('ldr', 'r2, [ip, #0x14]', None),
    0x60fc: ('and', 'r0, r0, r2', None),
    0x6104: ('ldr', 'r2, [pc, #0xe04]', '0x21801012'),
    0x6120: ('strh', 'r1, [r2]', None),
    0x6128: ('strh', 'r0, [r2, #2]', None),
    0x6134: ('strh', 'r1, [r2, #4]', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    rows = {}
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == literal, (hex(pc), row)
        rows[hex(pc)] = row
    assert 0xc14ded20 + 0x88 == 0xc14de480 + 0x928 == 0xc14deda8
    assert 0x5ffe0000 + 0x1cc < 0x5ffe0000 + 0x200
    assert im.u32(0xf56d4) == 0x5ffe0000
    result = {
        'scope': 'conditional successful c234 first page and direct 6e60 allocator-to-NAND-row handoff',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'row_word_alias': {
            'allocator_store': '0xc14ded20+0x88',
            'writer_load': '0xc14de480+0x928',
            'resolved_address': '0xc14deda8'},
        'runtime_inputs': ['[0xc14ded20+0x82] bitmap cursor',
                           '[0xc14ded20+0x84] geometry selector',
                           '[0xc14c3abe] and [0xc14c3ac0] geometry',
                           '[0xc14c7607] row shift',
                           '[0xc14de480+0x14] NAND address mask',
                           '6e60 return and controller status'],
        'conditional_flow': [
            'c378 passes r0=0 to 6e60; on its zero return c38c loads the row word written by 7048.',
            'c438/c44c copies 0x200 bytes from the shadow on the previously audited successful first iteration.',
            'c48c sends program setup 0x80; c4a8/c4b0 passes the same row word to 60f4.',
            '60f4 masks the row word and writes NAND address-cycle MMIO at 0x21801012/14/16.',
        ],
        'limits': [
            'The runtime bitmap, geometry, row word, physical NAND chip and controller response are unavailable.',
            'The path is conditional on earlier storage/PTBL gates and successful 6e60; no NAND operation was executed.',
            'Sending a row address and program command does not prove commit, cold-boot readback or byte value 1.',
            'The row address may change between runs due to allocation and bad-block state; factory PTBL alone cannot name the actual page.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
