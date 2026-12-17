#!/usr/bin/env python3
"""Check whether the selector loop necessarily sets the USB handle bit-0 gate."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'selector_helper_args': image.disasm(0x355660, 0x35566C),
        'selector_getter': image.disasm(0xC191C, 0xC1938),
        'caller_predicate': image.disasm(0xB4C50, 0xB4C94),
        'selector_loop_entry': image.disasm(0xC1938, 0xC1964),
        'handle_helper': image.disasm(0x395EA8, 0x395EB4),
        'handle_or': image.disasm(0x19580C, 0x195854),
        'event_bit_test': image.disasm(0xB1690, 0xB16D4),
        'entry_field_copy': image.disasm(0x195BD8, 0x195BF4),
        'copied_bit_test': image.disasm(0xB2058, 0xB2064),
    }
    rows = {int(r['vma'], 16): r for group in windows.values() for r in group}
    expected = {
        0x355660: ('mov', 'r1, #7'),
        0x355664: ('mov', 'r0, #0'),
        0xC1920: ('cmp', 'r0, #1'),
        0xC1934: ('b', '#0x18b78'),
        0xB4C50: ('bl', '#0x355660'),
        0xB4C54: ('bl', '#0xc191c'),
        0xB4C58: ('cmp', 'r0, #5'),
        0xB4C5C: ('beq', '#0xb4c94'),
        0xB4C90: ('blne', '#0xc1938'),
        0xC1944: ('ldr', 'r1, [pc, #0x314]'),
        0xC1948: ('bl', '#0x395ea8'),
        0xC194C: ('bl', '#0x19580c'),
        0xC1954: ('ldr', 'r0, [r4]'),
        0x395EA8: ('ldr', 'r0, [r1]'),
        0x395EAC: ('mov', 'r1, #1'),
        0x195844: ('ldrne', 'r0, [r4, #0x14]'),
        0x19584C: ('orrne', 'r0, r0, r5'),
        0x195850: ('strne', 'r0, [r4, #0x14]'),
        0xB16A8: ('ldr', 'r2, [pc, #0x7ac]'),
        0xB16B0: ('bl', '#0x195b98'),
        0xB16B4: ('bl', '#0xb2058'),
        0x195BEC: ('ldr', 'r0, [r5, #0x14]'),
        0x195BF0: ('str', 'r0, [r6, #8]'),
        0xB2058: ('ldr', 'r0, [sp, #8]'),
        0xB205C: ('tst', 'r0, #1'),
    }
    for address, pair in expected.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == pair, (hex(address), row, pair)
    assert rows[0xC1944]['literal']['u32'] == '0xc140e644'
    assert rows[0xB16A8]['literal']['u32'] == '0xc140e644'
    assert rows[0xC1950]['literal']['u32'] == '0xc09b5214'
    assert image.u32(0xC09B5214) == 5
    assert image.u32(0xC09B4BBC) == 6
    calls = image.branch_candidates([0xC1938])['0x000c1938']
    assert [int(r['vma'], 16) for r in calls] == [0xB4C90]

    evidence = {
        'scope': 'local A32 path at selector getter/loop and handle bit-0 gate; '
                 'no global writer schedule or runtime state claim',
        'section_sha256': {s['name']: s['output_sha256'] for s in image.manifest['sections']},
        'factory_data_initializers': {
            'selector_c09b5214': image.span(0xC09B5214, 4),
            'gate_c09b4bbc': image.span(0xC09B4BBC, 4),
        },
        'direct_selector_loop_calls': calls,
        'windows': windows,
        'asserted_instruction_count': len(expected),
        'derived_conditional': {
            'if_selector_still_5_at_b4c54': 'b4c5c skips c1938 and its OR1',
            'if_c1938_reached_with_valid_handle': 'c194c sets entry+0x14 bit0 before selector comparison',
            'later_event': 'b1690 reads same handle field into stack+8, then tests bit0',
        },
    }
    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-selector-bit-gate-191.json'
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'asserted_instructions': len(expected),
                      'factory_selector': 5, 'factory_gate': 6}))


if __name__ == '__main__':
    main()
