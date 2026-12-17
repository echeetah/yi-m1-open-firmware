#!/usr/bin/env python3
"""Direct A32 entrance census and local causal order for USB backend mode 5."""

import json
from pathlib import Path
import struct

from trusted_image import BASES, Image


def exact_words(image, value):
    return {name: [f'0x{BASES[name] + off:08x}'
                   for off in range(0, len(blob) - 3, 4)
                   if struct.unpack_from('<I', blob, off)[0] == value]
            for name, blob in image.blobs.items()}


def main():
    image = Image()
    targets = (0xB1930, 0xB1C28, 0xB4CF0, 0xC1938, 0xB0AE8)
    entrances = image.branch_candidates(targets)
    expected_sites = {
        0xB1930: [0xB1C7C],
        0xB1C28: [0x1D260, 0x3FD7E8],
        0xB4CF0: [0xB19C4, 0xC19FC],
        0xC1938: [0xB4C90],
        0xB0AE8: [0x20910],
    }
    for target, expected in expected_sites.items():
        found = [int(row['vma'], 16) for row in entrances[f'0x{target:08x}']]
        assert found == expected, (hex(target), found, expected)
        for call in entrances[f'0x{target:08x}']:
            ins = image.disasm(int(call['vma'], 16), int(call['vma'], 16) + 4)[0]
            assert ins['mnemonic'].startswith('bl'), ins
    pointers = {f'0x{value:08x}': exact_words(image, value)
                for value in (0xB1930, 0xB1C28, 0xB4CF0, 0xC140116C)}
    assert all(not pointers[f'0x{value:08x}'][section]
               for value in (0xB1930, 0xB1C28, 0xB4CF0)
               for section in BASES)
    assert pointers['0xc140116c']['text']

    windows = {
        'restore': image.disasm(0xB0AF8, 0xB0B20),
        'event_guard': image.disasm(0xB1C28, 0xB1C88),
        'preference_router': image.disasm(0xB1930, 0xB19C8),
        'selector_router': image.disasm(0xC1938, 0xC1A00),
        'selector_entry': image.disasm(0xB4C68, 0xB4C94),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    required = {
        0xB0B00: ('ldrb', 'r0, [r4, #0x1cc]'),
        0xB0B1C: ('strb', 'r0, [r5, #0xc]'),
        0xB1C54: ('bl', '#0xb172c'),
        0xB1C60: ('beq', '#0xb1c84'),
        0xB1C7C: ('bl', '#0xb1930'),
        0xB1940: ('ldrb', 'r0, [r3, #0xc]'),
        0xB19A0: ('mov', 'r0, #5'),
        0xB19C4: ('bl', '#0xb4cf0'),
        0xC1950: ('ldr', 'r4, [pc, #0x304]'),
        0xC1954: ('ldr', 'r0, [r4]'),
        0xC1958: ('cmp', 'r0, #5'),
        0xC1960: ('popeq', '{r4, r5, pc}'),
        0xC1980: ('subs', 'r0, r0, #2'),
        0xC1984: ('beq', '#0xc19d4'),
        0xC19D8: ('str', 'r5, [r4]'),
        0xC19EC: ('strb', 'r0, [r1, #0xc]'),
        0xC19FC: ('bl', '#0xb4cf0'),
    }
    for address, want in required.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == want, (hex(address), row, want)
    assert rows[0xC1950]['literal']['u32'] == '0xc09b5214'
    assert rows[0xB193C]['literal']['u32'] == '0xc140116c'
    assert rows[0xC19E4]['literal']['u32'] == '0xc140116c'

    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-entry-causality-190.json'
    evidence = {
        'scope': 'all A32-aligned direct branch encodings in trusted .text to five '
                 'named entries; exact aligned pointer words in three trusted '
                 'sections; local byte-anchored control flow only',
        'limitations': 'Cannot exclude computed addresses, runtime callback '
                       'registrations, Thumb entries, DMA, IRQ, or actual '
                       'time/order on camera',
        'section_sha256': {s['name']: s['output_sha256'] for s in image.manifest['sections']},
        'direct_entrances': entrances,
        'exact_pointer_words': pointers,
        'windows': windows,
        'required_instruction_count': len(required),
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'direct_backend_calls': 2,
                      'direct_preference_router_calls': 1,
                      'direct_event_guard_calls': 2,
                      'asserted_instructions': len(required)}))


if __name__ == '__main__':
    main()
