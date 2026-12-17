#!/usr/bin/env python3
"""Bounded byte-anchored audit of the late USB preference guard exit."""

import json
import struct
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'guard_first_helper': (0xb1fe8, 0xb1ff8),
        'first_helper_body': (0x30fa6c, 0x30fa78),
        'guard': (0xb172c, 0xb183c),
        'guard_tail': (0x11b98, 0x11ba0),
        'late_helper': (0xb16ec, 0xb172c),
        'late_helper_tail': (0x19d44, 0x19d4c),
        'first_gate': (0xb1690, 0xb16d4),
        'register_helper': (0x312454, 0x312460),
        'flag_helper': (0xb207c, 0xb2088),
        'mode_ioctl': (0x2fe23c, 0x2fe258),
        'ioctl_front': (0x3eaf6c, 0x3eafb0),
        'ioctl_dispatch': (0x42c798, 0x42c7e4),
        'ioctl_case_2c': (0x42c920, 0x42c928),
        'controller_check': (0x2ec914, 0x2ec988),
        'caller': (0xb1c28, 0xb1c88),
        'preference_read': (0xb1930, 0xb19c8),
    }
    decoded = {name: image.disasm(*bounds) for name, bounds in windows.items()}
    rows = {int(row['vma'], 16): row for group in decoded.values() for row in group}
    expected = {
        0x30fa6c: ('mov', 'r4, #0'),
        0xb1754: ('strbeq', 'r6, [r1, #0xc]'),
        0xb1758: ('moveq', 'r0, #1'),
        0xb17cc: ('bl', '#0xb1690'),
        0xb17dc: ('bl', '#0x2fe23c'),
        0xb17e0: ('cmp', 'r0, #1'),
        0xb17e4: ('beq', '#0xb17f0'),
        0xb1800: ('mov', 'r0, #1'),
        0xb1804: ('subs', 'r0, r0, #1'),
        0xb1808: ('beq', '#0xb1824'),
        0xb1824: ('bl', '#0xb16ec'),
        0xb1828: ('bl', '#0x312454'),
        0xb182c: ('moveq', 'r4, #1'),
        0xb1830: ('cmp', 'r5, #0'),
        0xb1834: ('beq', '#0xb17cc'),
        0xb1838: ('b', '#0x11b98'),
        0x11b98: ('mov', 'r0, r4'),
        0x11b9c: ('pop', '{r4, r5, r6, pc}'),
        0xb1728: ('b', '#0x19d44'),
        0xb16c4: ('moveq', 'r0, #1'),
        0xb16c8: ('popeq', '{r1, r2, r3, pc}'),
        0x19d44: ('mov', 'r0, #1'),
        0x19d48: ('pop', '{pc}'),
        0x312454: ('mov', 'r5, r0'),
        0x312458: ('cmp', 'r5, #1'),
        0x31245c: ('mov', 'pc, lr'),
        0x2fe23c: ('subs', 'r0, r0, #3'),
        0x2fe248: ('movls', 'r1, #0x2c'),
        0x2fe24c: ('movls', 'r0, #3'),
        0x2fe250: ('bls', '#0x3eaf6c'),
        0x42c920: ('bl', '#0x2ec914'),
        0x2ec920: ('cmp', 'r0, #1'),
        0x2ec93c: ('beq', '#0x2ec980'),
        0x2ec980: ('mov', 'r0, #1'),
        0xb1c54: ('bl', '#0xb172c'),
        0xb1c58: ('movs', 'r4, r0'),
        0xb207c: ('lsleq', 'r4, r4, #0x18'),
        0xb2080: ('asreq', 'r4, r4, #0x18'),
        0xb1c60: ('beq', '#0xb1c84'),
        0xb1c7c: ('bl', '#0xb1930'),
        0xb1940: ('ldrb', 'r0, [r3, #0xc]'),
        0xb1950: ('beq', '#0xb197c'),
        0xb19a0: ('mov', 'r0, #5'),
        0xb19a4: ('b', '#0xb19c4'),
        0xb19c4: ('bl', '#0xb4cf0'),
    }
    # The register helper is an intentional non-ABI r5 writer. The prior
    # report's r5=0 invariant therefore cannot hold after 0xb1828.
    for address, wanted in expected.items():
        row = rows[address]
        actual = (row['mnemonic'], row['operands'])
        assert actual == wanted, (hex(address), actual, wanted)
    assert rows[0xb173c]['literal']['u32'] == '0x554f4646'
    assert rows[0xb174c]['literal']['u32'] == '0xc140116c'
    assert rows[0xb193c]['literal']['u32'] == '0xc140116c'
    assert rows[0x2ec918]['literal']['u32'] == '0xc159c30c'
    assert rows[0x2ec928]['literal']['u32'] == '0x22000314'
    assert rows[0x2ec930]['literal']['u32'] == '0xc09df964'
    keys = image.read(0x91a4f4, 0x17)
    assert [i for i, key in enumerate(keys) if key == 0x2c] == [20]
    offset_address = 0x91a4f4 - 2 * 20 - 4
    offset = struct.unpack('<H', image.read(offset_address, 2))[0]
    assert offset == 0x140 and 0x42c7e0 + offset == 0x42c920
    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-late-guard-return-184-v2.json'
    record = {
        'scope': 'conditional static control-flow witness; no runtime reachability or transitive RAM-write proof',
        'section_sha256': {item['name']: item['output_sha256'] for item in image.manifest['sections']},
        'asserted_instruction_count': len(expected),
        'windows': decoded,
        'r4_initializer': rows[0x30fa6c],
        'ioctl_key_2c': {'key_slot': image.span(0x91a4f4 + 20, 1),
                         'offset_slot': image.span(offset_address, 2),
                         'dispatch_target': '0x0042c920'},
        'conditional_witness': [
            'early return condition false', '0xb1690 returns nonzero',
            '0x2fe23c(3) / ioctl key 0x2c / 0x2ec914 returns 1',
            '0xb16ec returns normally through 0x19d44 with r0=1',
            '0x312454 sets r5=1 and EQ', '0xb182c sets r4=1',
            '0xb1834 backedge not taken', '0x11b98 returns r0=1',
        ],
    }
    output.write_text(json.dumps(record, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'evidence': str(output), 'asserted_instructions': len(expected)}))


if __name__ == '__main__':
    main()
