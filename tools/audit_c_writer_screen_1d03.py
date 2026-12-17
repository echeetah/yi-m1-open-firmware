#!/usr/bin/env python3
"""Read-only GUI descriptor identity for the event-0x62 C writer path."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x149c20: ('ldr', 'r0, [r6, #0x184]'),
    0x149c24: ('ldr', 'r2, [r0, #0x414]'),
    0x149c28: ('mov', 'r1, r5'),
    0x149c2c: ('blx', 'r2'),
    0x148c10: ('str', 'lr, [sp, #-4]!'),
    0x148c14: ('bl', '#0x148dbc'),
    0x148c18: ('subs', 'r2, r2, #0x56'),
    0x148c1c: ('beq', '#0x148c64'),
    0x148c20: ('ldr', 'r3, [pc, #0x128]'),
    0x148c24: ('subs', 'r2, r2, r3'),
    0x148c28: ('beq', '#0x148c3c'),
    0x148c2c: ('ldr', 'r3, [pc, #0x120]'),
    0x148c30: ('cmp', 'r2, r3'),
    0x148c34: ('blne', '#0x1489b4'),
    0x148dbc: ('sub', 'sp, sp, #0x14'),
    0x148dc0: ('ldr', 'r2, [r1, #8]'),
    0x1489dc: ('ldr', 'r2, [r5, #8]'),
    0x148ba4: ('bl', '#0x14e8ac'),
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
    descriptors = []
    for row, address, identifier, callback in (
        (0x61bb74, 0xc09ccc58, 0x1d00, 0x186118),
        (0x61bba8, 0xc09bb6ac, 0x1d03, 0x148c10),
    ):
        assert image.u32(row) == address
        assert image.u32(address) == identifier
        assert image.u32(address + 0x414) == callback
        descriptors.append(dict(registry_row=f'0x{row:08x}',
                                descriptor=f'0x{address:08x}',
                                screen_id=f'0x{identifier:04x}',
                                input_callback=f'0x{callback:08x}'))
    assert image.disasm(0x148c20, 0x148c24)[0]['literal']['u32'] == '0x0001001b'
    assert image.disasm(0x148c2c, 0x148c30)[0]['literal']['u32'] == '0x0000ff93'
    code = 0x62
    after_56 = (code - 0x56) & 0xffffffff
    after_1001b = (after_56 - 0x1001b) & 0xffffffff
    assert after_56 != 0 and after_1001b != 0 and after_1001b != 0xff93
    direct = image.branch_candidates([0x1489b4])['0x001489b4']
    assert [r['vma'] for r in direct] == ['0x00148c34']
    result = {
        'scope': 'Saved registry/descriptor identity and local event-0x62 dispatch to one C recompute caller',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'descriptors': descriptors,
        'direct_branch_to_1489b4': direct,
        'event62_dispatch_arithmetic': dict(after_sub_0x56=f'0x{after_56:08x}',
                                            after_sub_0x1001b=f'0x{after_1001b:08x}',
                                            reaches_1489b4=True),
        'conclusion': 'The saved +0x414 input callback for screen 0x1d03 is 0x148c10, which can pass event code 0x62 to 0x1489b4; screen 0x1d00 instead uses 0x186118.',
        'limitations': [
            'The active descriptor in [r6+0x184] is runtime state; saved registry membership does not prove either screen is active.',
            'Event 0x62 producer, nested 0x71 predicate, actual C value, and persistence to later ...a0 are unknown.',
            'Other direct or indirect paths to C may exist.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; saved screens 0x1d03 and 0x1d00 use different callbacks')


if __name__ == '__main__':
    main()
