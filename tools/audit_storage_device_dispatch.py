#!/usr/bin/env python3
"""Read-only, byte-anchored audit of the first storage device handoff."""
import json
import sys
from pathlib import Path

from trusted_image import Image


def main():
    output = Path(sys.argv[1])
    image = Image()
    anchors = {
        # Constructor of the 0x1020-byte controller region.
        0x1dec08: ('ldr', 'r6, [pc, #0x1a0]'),
        0x1dec2c: ('mov', 'r5, r2'),
        0x1dec5c: ('str', 'r5, [r4]'),
        0x1dec64: ('str', 'r4, [r4, #0x10]'),
        0x1dec68: ('str', 'r4, [r4, r6]'),
        0x1dec74: ('str', 'r0, [r4, #8]'),
        0x1dec78: ('add', 'r0, r4, r6'),
        0x1dec7c: ('str', 'r4, [r0, #0x28]'),
        # The constructor's third argument is a runtime parent object.
        0x1fd110: ('ldr', 'r2, [r6, #0x10]'),
        0x1fd114: ('ldr', 'r2, [r2, #0x60]'),
        0x1fd124: ('bl', '#0x1debf4'),
        # First request path.
        0x1df3bc: ('str', 'r7, [fp, #0x84]'),
        0x1df7f0: ('strb', 'r5, [r7, #0x56]'),
        0x1df810: ('strh', 'r0, [r7, #0xc]'),
        0x1df818: ('mov', 'r4, #5'),
        0x1df858: ('str', 'r7, [r6, #0x50]'),
        0x1df86c: ('add', 'r0, r6, #0x28'),
        0x1df870: ('bl', '#0x1e0438'),
        0x1e05f8: ('mov', 'r0, r2'),
        0x1e05fc: ('bl', '#0x1e040c'),
        0x1e0410: ('ldr', 'r4, [r0]'),
        0x1e0414: ('ldrh', 'r2, [r4, #0x1a]'),
        0x1e0418: ('ldr', 'r1, [r4, #0x84]'),
        0x1e041c: ('ldr', 'r0, [r4]'),
        0x1e0420: ('bl', '#0x1fde8c'),
        # The first optional indirect guard and the eventual device dispatch.
        0x1fdf28: ('ldr', 'r0, [r4, #8]'),
        0x1fdf30: ('beq', '#0x1fe25c'),
        0x1fdf34: ('ldr', 'r0, [r0, #0x10]'),
        0x1fdf38: ('ldr', 'r1, [r0, #0x44]'),
        0x1fdf3c: ('blx', 'r1'),
        0x1fe25c: ('moveq', 'r0, #0x11'),
        0x1fe260: ('popeq', '{r4, r5, r6, r7, pc}'),
        0x1fe2c8: ('ldr', 'r0, [r4, #8]'),
        0x1fe2cc: ('str', 'r0, [r6, #0x2c]'),
        0x1fe2d0: ('str', 'r4, [r6, #0x24]'),
        0x1fe2d8: ('bl', '#0x1fe2e4'),
        0x1fe2e4: ('mov', 'r2, r0'),
        0x1fe2e8: ('ldrh', 'r0, [r1, #0x28]'),
        0x1fe2f4: ('bhi', '#0x1f9c8c'),
        0x1fe304: ('ldr', 'r0, [r2, #0x10]'),
        0x1fe308: ('ldr', 'r0, [r0, #0x60]'),
        0x1fe30c: ('ldr', 'r0, [r0, #0x38]'),
        0x1fe314: ('ldr', 'r2, [r0, #0x50]'),
        0x1fe318: ('bx', 'r2'),
    }
    checked = []
    for address, expected in anchors.items():
        row = image.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    assert image.u32(0x1dec08 + 8 + 0x1a0) == 0x1020
    assert 0x1020 + 0x28 == 0x1048
    assert 0x1020 + 0x50 == 0x1070
    result = {
        'method': 'trusted SHA-256 checked sections; ARM instructions checked byte-for-byte',
        'anchors': checked,
        'anchor_count': len(checked),
        'constructor_controller_offset': '0x1048',
        'constructor_parent': '[[caller_r6+0x10]+0x60] stored at [storage_context]',
        'first_guard_chain': '[parent+8] -> [+0x10] -> [+0x44] -> blx',
        'device_dispatch_chain': '[parent+8] -> [+0x10] -> [+0x60] -> [+0x38] -> [+0x50] -> bx',
        'limitations': [
            'Only a conditional synchronous route is proved; runtime gates are unresolved.',
            'Pointer values, dispatch target, and persistent carrier are not recovered.',
            'No target firmware or device code was executed.',
        ],
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} address anchors')


if __name__ == '__main__':
    main()
