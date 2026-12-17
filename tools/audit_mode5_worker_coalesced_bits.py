#!/usr/bin/env python3
"""Read-only A32 audit: control-request pop before mailbox on one worker snapshot."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    windows = {
        'worker': im.disasm(0x2F6A48, 0x2F6B14),
        'event_bit0_reader': im.disasm(0x28ED4, 0x28EE0),
        'control_38': im.disasm(0x2F71F4, 0x2F7200)
                      + im.disasm(0x2F7270, 0x2F72B4),
        'request_0308': im.disasm(0xA2CE8, 0xA2D00),
        'request_submit': im.disasm(0x109E5C, 0x109E84)
                          + im.disasm(0x2F5B20, 0x2F5B60),
        'mailbox_entry': im.disasm(0x2F692C, 0x2F6950),
    }
    rows = {int(r['vma'], 16): r for group in windows.values() for r in group}
    expected = {
        0x2F6A6C: ('add', 'r3, sp, #4'),
        0x2F6A7C: ('bl', '#0xee9b4'),
        0x2F6A9C: ('bl', '#0x28ed4'),
        0x2F6AA0: ('beq', '#0x2f6ab4'),
        0x2F6AAC: ('bl', '#0x195928'),
        0x2F6AB0: ('bl', '#0x2f70e4'),
        0x2F6AF8: ('ldr', 'r0, [sp, #4]'),
        0x2F6AFC: ('tst', 'r0, #0x10'),
        0x2F6B00: ('beq', '#0x2f6b14'),
        0x2F6B10: ('bl', '#0x2f692c'),
        0x28ED4: ('ldr', 'r0, [sp, #4]'),
        0x28ED8: ('tst', 'r0, #1'),
        0x2F71F4: ('orr', 'r1, r2, r1, lsl #4'),
        0x2F7274: ('cmp', 'r1, #0x38'),
        0x2F728C: ('bl', '#0x2f6894'),
        0xA2CF4: ('ldr', 'r0, [pc, #0x9cc]'),
        0xA2CF8: ('bl', '#0xf09f8'),
        0xA2CFC: ('bl', '#0x109e5c'),
        0x109E80: ('bl', '#0x2f5b0c'),
        0x2F5B54: ('ldr', 'r1, [pc, #0xb2c]'),
        0x2F5B58: ('bl', '#0x395ea8'),
        0x2F5B5C: ('bl', '#0x19580c'),
        0x2F6938: ('ldrb', 'r0, [r0, #1]'),
    }
    for addr, value in expected.items():
        actual = rows[addr]
        assert (actual['mnemonic'], actual['operands']) == value, (hex(addr), actual, value)
    assert rows[0xA2CF4]['literal']['u32'] == '0x08030002'
    assert rows[0x2F5B54]['literal']['u32'] == '0xc140e604'
    callers = im.branch_candidates([0xA2CAC])['0x000a2cac']
    assert len(callers) == 19
    assert [r['vma'] for r in im.branch_candidates([0x2F70E4])['0x002f70e4']] == ['0x002f6ab0']
    assert [r['vma'] for r in im.branch_candidates([0x2F692C])['0x002f692c']] == ['0x002f6b10']
    evidence = {
        'scope': 'conditional ordering of two bits from one worker event snapshot; no runtime timing proof',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'direct_a32_a2cac_callers': callers,
        'logical_condition': (
            'If sp+4 contains bits 0 and 0x10, outer flag check passes, current control '
            'packet encodes 0x38, FIFO is nonempty, and later mailbox guards pass, '
            '2f728c pops before 2f6b10 attempts mailbox send in the same worker iteration.'
        ),
        'not_proved': [
            'The 0x38 producer is scheduled before the first mailbox send.',
            'Both event bits are coalesced in one observed wait result.',
            'The FIFO seed and later 01 04 are present in the required order.',
            'The mailbox mode and handle query gates pass.',
            'Preference 1 exists in a persistent carrier or survives b172c.',
        ],
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-worker-coalesced-bits-196.json'
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'asserted_instructions': len(expected),
                      'a2cac_direct_callers': len(callers)}))


if __name__ == '__main__':
    main()
