#!/usr/bin/env python3
"""Bounded literal and instruction audit of the storage parent +8 frontier."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, BASES, sha


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    targets = (0xc144f4c0, 0xc144f4c8)
    occurrences = {}
    for target in targets:
        rows = []
        for section, blob in im.blobs.items():
            for offset in range(0, len(blob) - 3, 4):
                if struct.unpack_from('<I', blob, offset)[0] == target:
                    rows.append(im.span(BASES[section] + offset, 4))
        occurrences[f'0x{target:08x}'] = rows
    assert [(r['section'], r['vma']) for r in occurrences['0xc144f4c0']] == [
        ('text', '0x001c3838'), ('text', '0x001c5280')]
    assert not occurrences['0xc144f4c8']

    anchors = {
        0x1c32a0: ('add', 'r4, r5, #0x2a4'),
        0x1c32c0: ('mov', 'r0, r4'),
        0x1c32c4: ('mov', 'r2, #0x250'),
        0x1c32c8: ('mov', 'r1, #0'),
        0x1c32cc: ('bl', '#0x1b0794'),
        0x1c3520: ('ldr', 'r0, [pc, #0x310]'),
        0x1c3524: ('ldrb', 'r2, [r0, #0x32]'),
        0x1c51d8: ('ldreq', 'r0, [pc, #0xa0]'),
        0x1c51dc: ('bx', 'lr'),
        0x1c3a58: ('add', 'r4, r5, #0x2a4'),
        0x1c3a7c: ('beq', '#0x1c3ab0'),
        0x1c3a84: ('add', 'r4, r5, r0'),
        0x1c3ad0: ('mov', 'r0, #8'),
        0x1c3ad4: ('strb', 'r0, [r4, #8]'),
        0x1fdf28: ('ldr', 'r0, [r4, #8]'),
        0x1fdf30: ('beq', '#0x1fe25c'),
        0x1fdf34: ('ldr', 'r0, [r0, #0x10]'),
        0x1fdf38: ('ldr', 'r1, [r0, #0x44]'),
        0x1fdf3c: ('blx', 'r1'),
        0x1fe304: ('ldr', 'r0, [r2, #0x10]'),
        0x1fe308: ('ldr', 'r0, [r0, #0x60]'),
        0x1fe30c: ('ldr', 'r0, [r0, #0x38]'),
        0x1fe314: ('ldr', 'r2, [r0, #0x50]'),
        0x1fe318: ('bx', 'r2'),
    }
    checked = []
    for address, expected in anchors.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    assert checked[5]['literal']['u32'] == '0xc144f4c0'
    assert checked[7]['literal']['u32'] == '0xc144f4c0'
    assert im.u32(0x1c3390) == 0xc144f21c
    assert 0xc144f21c + 0x2a4 + 8 == 0xc144f4c8
    result = {
        'classification': 'static bounded literal census; camera untested',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'exact_aligned_literals': occurrences,
        'anchors': checked,
        'scope': 'Exact aligned 32-bit values in trusted text/rodata/data, plus selected control-flow instructions. Computed addresses, dynamic pointers, other images, and runtime writes are outside the census.',
        'finding': 'The only exact parent-address literals have reader/return uses. No exact gate-address literal exists. The conditional one-byte writer does not determine the 32-bit pointer later read from parent+8.',
        'limit': 'Neither persistent storage nor its absence can be inferred beyond the indirect callbacks at 0x1fdf3c and 0x1fe318.',
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(f"checked {len(checked)} instruction anchors; {len(occurrences['0xc144f4c0'])} parent literals; {len(occurrences['0xc144f4c8'])} gate literals")


if __name__ == '__main__':
    main()
