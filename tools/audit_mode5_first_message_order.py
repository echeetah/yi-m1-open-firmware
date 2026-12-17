#!/usr/bin/env python3
"""Bounded, read-only audit of restore-before-dispatch on the first mailbox message."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'mailbox_receive_and_first_gate': image.disasm(0x25FD8, 0x26050),
        'gate_body': image.disasm(0x30AB50, 0x30AB5C),
        'record_preservation': image.disasm(0x182F8, 0x18304),
        'restore_then_event': image.disasm(0x25D98, 0x25DC8),
        'record_four_bypass': image.disasm(0x206C8, 0x206EC),
        'restore_call_and_return': image.disasm(0x208F4, 0x20918) + image.disasm(0x209E0, 0x20A00),
        'preference_copy': image.disasm(0xB0AF4, 0xB0B20),
        'event_type_one': image.disasm(0xAA618, 0xAA650),
        'boot_shadow_and_irq_setup': image.disasm(0xDBAC, 0xDBC0) + image.disasm(0xDC4C, 0xDC60)
                                      + image.disasm(0xDD74, 0xDD7C) + image.disasm(0xDEBC, 0xDED0)
                                      + image.disasm(0x322438, 0x32243C),
    }
    rows = {int(r['vma'], 16): r for group in windows.values() for r in group}
    expected = {
        0x25FE8: ('ldr', 'r2, [pc, #0x67c]'),
        0x25FF0: ('bl', '#0x1999c4'),
        0x25FFC: ('ldr', 'r0, [sp]'),
        0x26008: ('ldrsb', 'r1, [r0, #6]'),
        0x2600C: ('strb', 'r1, [sp, #0xd6]'),
        0x26010: ('ldrsb', 'r1, [r0, #7]'),
        0x26014: ('strb', 'r1, [sp, #0xd7]'),
        0x26024: ('ldr', 'r4, [pc, #-0x490]'),
        0x2602C: ('bl', '#0x30ab50'),
        0x26030: ('bne', '#0x26048'),
        0x26038: ('str', 'r0, [r4, #0x10]'),
        0x2603C: ('add', 'r0, sp, #0xd4'),
        0x26040: ('bl', '#0x25d98'),
        0x26048: ('add', 'r0, sp, #0xd4'),
        0x30AB50: ('ldr', 'r0, [r4, #0x10]'),
        0x30AB54: ('cmp', 'r0, #0'),
        0x182F8: ('mov', 'r5, r0'),
        0x25DA0: ('bl', '#0x182f8'),
        0x25DB0: ('mov', 'r0, r5'),
        0x25DB4: ('bl', '#0x203e4'),
        0x25DB8: ('mov', 'r0, r5'),
        0x25DBC: ('bl', '#0xaa618'),
        0x206D0: ('ldrbeq', 'r0, [fp, #2]'),
        0x206D4: ('cmpeq', 'r0, #1'),
        0x206D8: ('bne', '#0x208f4'),
        0x206DC: ('ldrb', 'r0, [fp, #3]'),
        0x206E0: ('cmp', 'r0, #0xb'),
        0x206E4: ('cmpne', 'r0, #8'),
        0x206E8: ('bne', '#0x208f4'),
        0x208F4: ('mov', 'r0, r4'),
        0x208F8: ('bl', '#0xb77d4'),
        0x20910: ('bl', '#0xb0ae8'),
        0x209FC: ('pop', '{r1, r2, r4, r5, r6, r7, r8, sl, fp, pc}'),
        0xB0B00: ('ldrb', 'r0, [r4, #0x1cc]'),
        0xB0B04: ('bl', '#0xb4ddc'),
        0xB0B18: ('ldrb', 'r0, [r4, #0x1cc]'),
        0xB0B1C: ('strb', 'r0, [r5, #0xc]'),
        0xAA61C: ('ldrb', 'r1, [r0, #2]'),
        0xAA624: ('beq', '#0xaa648'),
        0xAA648: ('ldrb', 'r0, [r0, #3]'),
        0xAA64C: ('bl', '#0x1de04'),
        0xDBB8: ('bl', '#0xf5508'),
        0xDC5C: ('bl', '#0xdd54'),
        0xDD78: ('bl', '#0xdeb4'),
        0xDEC0: ('bl', '#0x2f5c34'),
        0xDEC8: ('bl', '#0x322438'),
        0x322438: ('b', '#0x2fd950'),
    }
    for addr, wanted in expected.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(addr), row, wanted)
    for addr, value in {0x25FE8: 0xC140E780, 0x26024: 0xC14E1244,
                        0xB0AF8: 0xC14038E4, 0xB0B14: 0xC140116C}.items():
        assert rows[addr]['literal']['u32'] == f'0x{value:08x}'
    callers = image.branch_candidates([0x25D98, 0x203E4, 0xB0AE8])
    assert [r['vma'] for r in callers['0x00025d98']] == ['0x00026040']
    assert [r['vma'] for r in callers['0x000203e4']] == ['0x00025db4']
    assert [r['vma'] for r in callers['0x000b0ae8']] == ['0x00020910']
    evidence = {
        'scope': 'conditional same-record order in first mailbox message; no runtime or hardware observation',
        'section_sha256': {s['name']: s['output_sha256'] for s in image.manifest['sections']},
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'direct_a32_callers': callers,
        'limitations': [
            'first-message gate [c14e1244+0x10] must be zero',
            'the record must reach 0x206d0, then the 0x208f4-to-0x20910 callees must return normally',
            'intervening helpers or asynchronous writers may change the preference',
            'record+2,+3 must be 1,4 for 0xca04 and downstream dispatch guards must pass',
            'the mailbox first message may have a different record; 0x14 controller reply is hypothetical',
            'boot registration attempts before this handler do not establish runtime task scheduling',
        ],
    }
    path = Path(__file__).resolve().parents[1] / 'evidence/mode5-first-message-order-193-v2.json'
    path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(path), 'asserted_instructions': len(expected)}))


if __name__ == '__main__':
    main()
