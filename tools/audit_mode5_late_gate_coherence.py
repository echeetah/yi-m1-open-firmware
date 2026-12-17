#!/usr/bin/env python3
"""Bounded consistency check of the late guard's two shared USB status gates."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'first_gate': (0xb1690, 0xb16d4),
        'status_reader': (0xdd128, 0xdd168),
        'mmio_reader': (0x2f6fd8, 0x2f7020),
        'stack_word_test': (0xb2058, 0xb2064),
        'stack_word_producer': (0x195b98, 0x195bf8),
        'status_copy': (0xb1ee0, 0xb1f04),
        'controller_check': (0x2ec914, 0x2ec988),
    }
    decoded = {name: image.disasm(*bounds) for name, bounds in windows.items()}
    rows = {int(row['vma'], 16): row for group in decoded.values() for row in group}
    expected = {
        0xb169c: ('bl', '#0xdd128'),
        0xb16a0: ('tst', 'r0, #1'),
        0xb16a4: ('bne', '#0xb16cc'),
        0xb16ac: ('bl', '#0xe150'),
        0xb16b0: ('bl', '#0x195b98'),
        0xb16b4: ('bl', '#0xb2058'),
        0xb16b8: ('beq', '#0xb16c4'),
        0xb16c4: ('moveq', 'r0, #1'),
        0xdd12c: ('mov', 'r0, #0x314'),
        0xdd130: ('bl', '#0x2f6fd8'),
        0xdd13c: ('mov', 'r0, #0'),
        0xdd140: ('popne', '{r1, pc}'),
        0xdd14c: ('bl', '#0xb1ee0'),
        0xdd150: ('ldr', 'r0, [sp]'),
        0xdd15c: ('movhs', 'r0, #1'),
        0xdd160: ('movlo', 'r0, #4'),
        0x2f6ff8: ('orr', 'r0, r0, #0x22000000'),
        0x2f6ffc: ('ldr', 'r1, [r0]'),
        0xb1eec: ('ldrne', 'r2, [r3]'),
        0xb1ef0: ('movne', 'r3, r1'),
        0xb1ef8: ('str', 'r2, [r3]'),
        0xb2058: ('ldr', 'r0, [sp, #8]'),
        0xb205c: ('tst', 'r0, #1'),
        0x195bd0: ('mvneq', 'r4, #0x29'),
        0x195bd4: ('beq', '#0x195bf4'),
        0x195bec: ('ldr', 'r0, [r5, #0x14]'),
        0x195bf0: ('str', 'r0, [r6, #8]'),
        0x2ec918: ('ldr', 'r1, [pc, #0xbcc]'),
        0x2ec920: ('cmp', 'r0, #1'),
        0x2ec928: ('ldr', 'r1, [pc, #0xbc0]'),
        0x2ec934: ('ldr', 'r0, [r1]'),
        0x2ec938: ('tst', 'r0, r2'),
        0x2ec93c: ('beq', '#0x2ec980'),
        0x2ec980: ('mov', 'r0, #1'),
    }
    for address, wanted in expected.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(address), row, wanted)
    assert rows[0xb1ee0]['literal']['u32'] == '0xc09b4ba4'
    assert rows[0x2ec918]['literal']['u32'] == '0xc159c30c'
    assert rows[0x2ec928]['literal']['u32'] == '0x22000314'
    assert rows[0x2ec930]['literal']['u32'] == '0xc09df964'
    assert image.u32(0xc09b4ba4) == 0x63
    assert image.u32(0xc09df964) == 0xffffffff
    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-late-gate-coherence-185.json'
    record = {
        'scope': 'static satisfying assignment for two shared MMIO checks; runtime path and side effects not proven',
        'section_sha256': {item['name']: item['output_sha256'] for item in image.manifest['sections']},
        'asserted_instruction_count': len(expected),
        'windows': decoded,
        'initial_words': [image.span(0xc09b4ba4, 4), image.span(0xc09df964, 4)],
        'conditional_assignment': {
            'mmio_0x22000314': 0,
            'ram_c09b4ba4': '0x00000063 (saved initializer; must still hold at runtime)',
            'ram_c09df964': '0xffffffff (saved initializer; must still hold at runtime)',
            'ram_c159c30c': 1,
            'b2058_stack_word_low_bit': 0,
            'implied_dd128_return': 4,
            'implied_b1690_return': 1,
            'implied_2ec914_return': 1,
        },
    }
    output.write_text(json.dumps(record, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'evidence': str(output), 'asserted_instructions': len(expected)}))


if __name__ == '__main__':
    main()
