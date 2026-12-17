#!/usr/bin/env python3
"""Bounded audit of two late-guard UI callees near the USB preference setter."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'first_ui_caller': image.disasm(0xa295c, 0xa2990),
        'second_ui_caller': image.disasm(0xa2c48, 0xa2c7c),
        'common_prologue_helper': image.disasm(0x3fd6d4, 0x3fd6e0),
        'actual_setter_entry': image.disasm(0x3fd778, 0x3fd7b8),
        'first_nested_body': image.disasm(0xa2568, 0xa26dc),
        'second_nested_body': image.disasm(0xa299c, 0xa2b98),
        'guard_calls': image.disasm(0xb176c, 0xb17c8) + image.disasm(0xb17f0, 0xb1800),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0xb177c: ('bl', '#0xa295c'),
        0xb17f0: ('bl', '#0xa2c48'),
        0xa2960: ('bl', '#0x3fd6d4'),
        0xa2974: ('bl', '#0xa2568'),
        0xa2c4c: ('bl', '#0x3fd6d4'),
        0xa2c64: ('bl', '#0xa299c'),
        0x3fd6d4: ('sub', 'sp, sp, #0x1c'),
        0x3fd6dc: ('mov', 'pc, lr'),
        0x3fd778: ('push', '{r0, r4, lr}'),
        0xa2600: ('ldr', 'r3, [pc, #0x31c]'),
        0xa2608: ('ldrb', 'r1, [r3, #0x3e]'),
        0xa26d8: ('pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
        0xa2a6c: ('ldr', 'r0, [pc, #-0x150]'),
        0xa2a70: ('ldrb', 'r6, [r0, #0x3e]'),
        0xa2b94: ('pop', '{r0, r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    }
    for address, wanted in expected.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(address), row, wanted)
    assert rows[0xa2600]['literal']['u32'] == '0xc140116c'
    assert rows[0xa2a6c]['literal']['u32'] == '0xc140116c'
    assert rows[0x3fd78c]['literal']['u32'] == '0xc140116c'
    for name in ('first_nested_body', 'second_nested_body'):
        for row in windows[name]:
            if not row['mnemonic'].startswith('str'):
                continue
            assert '#0xc]' not in row['operands'], (name, row)
    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-late-ui-false-writer-188.json'
    record = {
        'scope': 'selected reached bodies and direct STR/STRB +0xc only; computed aliases and transitive side effects not excluded',
        'section_sha256': {item['name']: item['output_sha256'] for item in image.manifest['sections']},
        'windows': windows, 'asserted_instruction_count': len(expected),
        'derived': {
            '3fd6d4_returns_before_3fd778': True,
            'selected_nested_bodies_have_direct_str_immediate_plus_0xc': False,
            'other_nested_callees_unresolved': True,
        },
    }
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'asserted_instructions': len(expected)}))


if __name__ == '__main__':
    main()
