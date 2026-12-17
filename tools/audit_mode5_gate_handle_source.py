#!/usr/bin/env python3
"""Bounded exact-literal census for the b1690 runtime handle c140e644."""

import json
import struct
from pathlib import Path

from trusted_image import BASES, Image


TARGET = 0xc140e644
WINDOW = 0x80


def main():
    image = Image()
    blob = image.blobs['text']
    base = BASES['text']
    slots = {base + offset for offset in range(0, len(blob) - 3, 4)
             if struct.unpack_from('<I', blob, offset)[0] == TARGET}
    loads = []
    candidates = []
    for offset in range(0, len(blob) - 3, 4):
        word = struct.unpack_from('<I', blob, offset)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base + offset
        disp = word & 0xfff
        slot = pc + 8 + (disp if word & (1 << 23) else -disp)
        if slot not in slots:
            continue
        source = image.disasm(pc, pc + 4)[0]
        register = source['operands'].split(',', 1)[0]
        window = image.disasm(pc + 4, min(pc + WINDOW, base + len(blob)))
        loads.append({'slot': image.span(slot, 4), 'load': source})
        for row in window:
            if not row['mnemonic'].startswith('str'):
                continue
            if f'[{register}]' not in row['operands'] and f'[{register}, #0]' not in row['operands']:
                continue
            candidates.append({'load': source, 'store': row,
                               'warning': 'textual match only; inspect register lifetime and CFG'})
    assert len(slots) == 12 and len(loads) == 30 and len(candidates) == 2
    assert [(int(item['load']['vma'], 16), int(item['store']['vma'], 16))
            for item in candidates] == [(0xdd43c, 0xdd440), (0xddfb4, 0xde018)]
    windows = {
        'registration_caller': image.disasm(0xdd2fc, 0xdd320),
        'registration_args_and_writer': image.disasm(0xdd420, 0xdd448),
        'registration_function': image.disasm(0x195690, 0x195760),
        'handle_reader': image.disasm(0xb16a8, 0xb16cc),
        'handle_deref': image.disasm(0xe150, 0xe15c),
        'record_reader': image.disasm(0x195b98, 0x195bf8),
        'stack_bit_test': image.disasm(0xb2058, 0xb2064),
        'flag_or': image.disasm(0x19580c, 0x19585c),
        'flag_and': image.disasm(0x195928, 0x19596c),
        'explicit_set_bit_0': image.disasm(0xdd880, 0xdd890),
        'explicit_clear_bit_0': image.disasm(0xde9b8, 0xde9c8),
        'false_store': image.disasm(0xddfb4, 0xde01c),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0xdd308: ('ldr', 'r0, [ip]'),
        0xdd310: ('bne', '#0xdd480'),
        0xdd424: ('mov', 'r0, #2'),
        0xdd428: ('str', 'r0, [sp, #0x2c]'),
        0xdd42c: ('mov', 'r0, #8'),
        0xdd430: ('str', 'r0, [sp, #0x28]'),
        0xdd434: ('add', 'r0, sp, #0x24'),
        0xdd438: ('bl', '#0x195690'),
        0xdd440: ('str', 'r0, [r4]'),
        0x195698: ('ldr', 'r0, [r6, #4]'),
        0x19569c: ('bics', 'r0, r0, #9'),
        0x1956d0: ('cmp', 'r5, #0'),
        0x1956d8: ('beq', '#0x195714'),
        0x1956ec: ('add', 'r4, r0, #1'),
        0x195700: ('str', 'r4, [r5, #8]'),
        0x195708: ('ldr', 'r0, [r6, #8]'),
        0x195710: ('str', 'r0, [r5, #0x14]'),
        0x195758: ('mov', 'r0, r4'),
        0xe150: ('ldr', 'r0, [r2]'),
        0xe154: ('mov', 'r1, sp'),
        0x195ba0: ('sub', 'r1, r0, #1'),
        0x195bb8: ('add', 'r5, r1, r0, lsl #3'),
        0x195bc4: ('ldr', 'r0, [r5, #8]'),
        0x195bec: ('ldr', 'r0, [r5, #0x14]'),
        0x195bf0: ('str', 'r0, [r6, #8]'),
        0xb2058: ('ldr', 'r0, [sp, #8]'),
        0xb205c: ('tst', 'r0, #1'),
        0x19584c: ('orrne', 'r0, r0, r5'),
        0x195850: ('strne', 'r0, [r4, #0x14]'),
        0x195960: ('andne', 'r0, r0, r7'),
        0x195964: ('strne', 'r0, [r5, #0x14]'),
        0xdd888: ('mov', 'r1, #1'),
        0xdd88c: ('bl', '#0x19580c'),
        0xde9c0: ('mvn', 'r1, #1'),
        0xde9c4: ('bl', '#0x195928'),
        0xde010: ('ldr', 'r2, [pc, #0xbb0]'),
        0xde018: ('str', 'r1, [r2]'),
    }
    for address, wanted in expected.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(address), row, wanted)
    assert rows[0xdd43c]['literal']['u32'] == f'0x{TARGET:08x}'
    assert rows[0xb16a8]['literal']['u32'] == f'0x{TARGET:08x}'
    assert rows[0x195bb0]['literal']['u32'] == '0xc15cbad4'
    assert rows[0xde010]['literal']['u32'] == '0xc14207d4'
    callers = image.branch_candidates([0xdd2fc])['0x000dd2fc']
    assert [row['vma'] for row in callers] == ['0x0000e0dc', '0x000dfa34']
    output = Path(__file__).resolve().parents[1] / 'evidence/mode5-gate-handle-source-186-v3.json'
    record = {
        'scope': 'aligned exact text literals and A32 PC-relative LDR only; stores in next 0x80 bytes are candidates, not proven writers',
        'section_sha256': {item['name']: item['output_sha256'] for item in image.manifest['sections']},
        'target': f'0x{TARGET:08x}', 'literal_slots': [image.span(slot, 4) for slot in sorted(slots)],
        'loads': loads, 'candidate_stores': candidates,
        'verified_windows': windows,
        'asserted_instruction_count': len(expected),
        'direct_registration_callers': callers,
        'derived_if_registration_succeeds': {
            'registration_flags': 8, 'entry_plus_8': 'nonzero handle',
            'entry_plus_0x14': 2, 'stack_plus_8_at_b2058': 2,
            'stack_bit_0': 0,
        },
        'reader_window': image.disasm(0xb1690, 0xb16d4),
        'handle_to_record_window': image.disasm(0x195b98, 0x195bf8),
    }
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'literal_slots': len(slots),
                      'loads': len(loads), 'candidate_stores': len(candidates)}))


if __name__ == '__main__':
    main()
