#!/usr/bin/env python3
"""Bounded direct-entry audit for the RAM preference restore routine."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, BASES, sha


ANCHORS = {
    0xdbb8: ('bl', '#0xf5508'),
    0xf5548: ('bl', '#0x18cbb4'),
    0x206d0: ('ldrbeq', 'r0, [fp, #2]'),
    0x206d4: ('cmpeq', 'r0, #1'),
    0x206d8: ('bne', '#0x208f4'),
    0x206dc: ('ldrb', 'r0, [fp, #3]'),
    0x206e0: ('cmp', 'r0, #0xb'),
    0x206e4: ('cmpne', 'r0, #8'),
    0x206e8: ('bne', '#0x208f4'),
    0x208f4: ('mov', 'r0, r4'),
    0x2090c: ('mov', 'r0, r4'),
    0x20910: ('bl', '#0xb0ae8'),
    0x20914: ('bl', '#0xf3b4'),
    0x25da0: ('bl', '#0x182f8'),
    0x25db0: ('mov', 'r0, r5'),
    0x25db4: ('bl', '#0x203e4'),
    0x25db8: ('mov', 'r0, r5'),
    0x25dbc: ('bl', '#0xaa618'),
    0xb0af8: ('ldr', 'r4, [pc, #0x1d4]'),
    0xb0b00: ('ldrb', 'r0, [r4, #0x1cc]'),
    0xb0b04: ('bl', '#0xb4ddc'),
    0xb0b18: ('ldrb', 'r0, [r4, #0x1cc]'),
    0xb0b1c: ('strb', 'r0, [r5, #0xc]'),
}


def aligned_pointer_hits(im, value):
    needle = struct.pack('<I', value)
    return {name: [hex(BASES[name] + off) for off in range(0, len(blob)-3, 4)
                   if blob[off:off+4] == needle]
            for name, blob in im.blobs.items()}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    rows = {}
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        rows[hex(pc)] = row
    assert rows[hex(0xb0af8)]['literal']['u32'] == '0xc14038e4'
    assert im.disasm(0xb0b14, 0xb0b18)[0]['literal']['u32'] == '0xc140116c'
    assert rows[hex(0xf5548)]['mnemonic'] == 'bl'
    assert 0x5ffe0000 + 0x1cc == 0x5ffe01cc
    assert 0xc14038e4 + 0x1cc == 0xc1403ab0
    assert 0xc140116c + 0xc == 0xc1401178

    targets = (0xb0ae8, 0xb1930, 0xb1c28)
    branches = im.branch_candidates(targets)
    assert {key: [row['vma'] for row in value] for key, value in branches.items()} == {
        '0x000b0ae8': ['0x00020910'],
        '0x000b1930': ['0x000b1c7c'],
        '0x000b1c28': ['0x0001d260', '0x003fd7e8'],
    }
    pointers = aligned_pointer_hits(im, 0xb0ae8)
    assert all(not hits for hits in pointers.values())
    result = {
        'scope': 'direct A32 callers and a concrete message-tail restore path; not all indirect or boot-stage entrances',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'direct_branch_candidates': branches,
        'aligned_pointer_hits_to_b0ae8': pointers,
        'address_arithmetic': {
            'shadow_byte': '0x5ffe01cc', 'ram_config_byte': '0xc1403ab0',
            'runtime_preference_byte': '0xc1401178'},
        'conditional_record_1_4_path': [
            'With [fp+2]=1 and [fp+3]=4, 206d8 does not branch; 206e8 branches to 208f4.',
            'On a normal route through the common suffix, 20910 calls b0ae8 before 25dbc calls aa618 on the same outer record.',
        ],
        'limits': [
            'The f5508 boot copy fills a RAM configuration block; its source shadow and cold-boot persistence remain unproved.',
            'Only one direct aligned A32 caller of b0ae8 is found; computed, Thumb, indirect and unavailable boot-stage calls are not excluded.',
            'Message delivery, normal nested returns and preservation of the record are not observed on the camera.',
            'Restoring the byte during message processing is not by itself an automatic backend-5 transition.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
