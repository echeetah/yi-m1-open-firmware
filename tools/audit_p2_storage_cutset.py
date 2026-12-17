#!/usr/bin/env python3
"""Read-only byte anchors for the bounded 0x1006/0x1b storage cutset."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = {
        0x27234: ('mov', 'r0, #1'),
        0x1df870: ('bl', '#0x1e0438'),
        0x1e05fc: ('bl', '#0x1e040c'),
        0x1e0410: ('ldr', 'r4, [r0]'),
        0x1e0418: ('ldr', 'r1, [r4, #0x84]'),
        0x1e041c: ('ldr', 'r0, [r4]'),
        0x1e0420: ('bl', '#0x1fde8c'),
        0x1c32a0: ('add', 'r4, r5, #0x2a4'),
        0x1c32c4: ('mov', 'r2, #0x250'),
        0x1c32cc: ('bl', '#0x1b0794'),
        0x1c3a84: ('add', 'r4, r5, r0'),
        0x1c3ad4: ('strb', 'r0, [r4, #8]'),
        0x1fd0d0: ('blx', 'r3'),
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
    for addr, expected in anchors.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    assert im.u32(0x1c3390) == 0xc144f21c
    assert 0xc144f21c + 0x2a4 + 8 == 0xc144f4c8
    result = {
        'scope': 'SHA-256-verified canonical sections; selected ARM instruction anchors, not a complete CFG or RAM trace',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'parent_initial_address': '0xc144f4c0',
        'parent_plus_8_initial_address': '0xc144f4c8',
        'first_unresolved_effect_before_request': '0x1fd0d0 blx r3',
        'first_unresolved_effect_inside_backend': '0x1fdf3c blx r1',
        'later_unresolved_dispatch': '0x1fe318 bx r2',
        'finding': 'No physical carrier is identified by these anchors. The zeroed initial parent+8 and conditional one-byte writer do not fix the later full pointer value.',
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} instruction anchors')


if __name__ == '__main__':
    main()
