#!/usr/bin/env python3
"""Trace the bounded IRQ flag source of the controller 0x74 request."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'irq_registration': image.disasm(0x2FDA2C, 0x2FDA4C),
        'worker_registration': image.disasm(0x2F5C9C, 0x2F5CC8),
        'irq_status': image.disasm(0x2FDB6C, 0x2FDB8C),
        'irq_bit4_post': image.disasm(0x2FDCB8, 0x2FDCCC),
        'worker_wait': image.disasm(0x2F6A6C, 0x2F6AE4),
        'wait_argument_helper': image.disasm(0xEE9B4, 0xEE9C4),
        'wait_handle_helper': image.disasm(0x3509A8, 0x3509B4),
        'wait_result_copy': image.disasm(0x195AD0, 0x195B20),
        'worker_bit4_test': image.disasm(0xF5FE0, 0xF5FEC),
        'request_header': image.disasm(0x2FCFD0, 0x2FD02C),
    }
    rows = {int(r['vma'], 16): r for group in windows.values() for r in group}
    expected = {
        0x2FDA34: ('ldr', 'ip, [pc, #0x2c8]'),
        0x2FDA44: ('mov', 'r0, #0x52'),
        0x2FDA48: ('bl', '#0x51c8'),
        0x2F5C9C: ('ldr', 'r2, [pc, #0x9ec]'),
        0x2F5CC4: ('bl', '#0x2eac'),
        0x2FDB70: ('ldr', 'r2, [pc, #0x194]'),
        0x2FDB74: ('ldr', 'r4, [r2, #4]'),
        0x2FDCB8: ('tst', 'r4, #0x10'),
        0x2FDCBC: ('ldrne', 'r1, [pc, #0x54]'),
        0x2FDCC4: ('movne', 'r1, #4'),
        0x2FDCC8: ('blne', '#0x19580c'),
        0x2F6A70: ('ldr', 'r1, [pc, #0x498]'),
        0x2F6A74: ('ldr', 'r4, [pc, #-0x3f4]'),
        0x2F6A7C: ('bl', '#0xee9b4'),
        0x2F6A80: ('bl', '#0x1959d4'),
        0x2F6AC8: ('bl', '#0xf5fe0'),
        0x2F6ACC: ('beq', '#0x2f6ae0'),
        0x2F6ADC: ('bl', '#0x2fcfd0'),
        0xEE9B8: ('bl', '#0x3509a8'),
        0xEE9BC: ('mov', 'r2, #1'),
        0x3509A8: ('str', 'r0, [sp]'),
        0x3509AC: ('ldr', 'r0, [r4]'),
        0x195AD0: ('ldr', 'r1, [r4, #0x14]'),
        0x195ADC: ('ands', 'r2, r1, r5'),
        0x195B00: ('str', 'r1, [fp]'),
        0xF5FE0: ('ldr', 'r0, [sp, #4]'),
        0xF5FE4: ('tst', 'r0, #4'),
        0x2FCFE4: ('tst', 'r0, #1'),
        0x2FCFE8: ('bne', '#0x2fd09c'),
        0x2FD004: ('mov', 'r0, #7'),
        0x2FD008: ('strb', 'r0, [sp, #2]'),
        0x2FD00C: ('mov', 'r0, #4'),
        0x2FD010: ('strb', 'r0, [sp, #3]'),
        0x2FD018: ('bl', '#0x2f6fc0'),
    }
    for addr, wanted in expected.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(addr), row, wanted)
    for addr, literal in {
        0x2FDA34: 0x2FDB6C,
        0x2F5C9C: 0x2F6A48,
        0x2FDB70: 0x3008C100,
        0x2FDCBC: 0xC140E604,
        0x2F6A70: 0x15F,
        0x2F6A74: 0xC140E604,
    }.items():
        assert rows[addr]['literal']['u32'] == f'0x{literal:08x}'
    assert [int(r['vma'], 16) for r in image.branch_candidates([0x2FCFD0])['0x002fcfd0']] == [0x2F6ADC]
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-ca04-irq-trigger-192.json'
    evidence = {
        'scope': 'static conditional chain from MMIO status bit to 0x74 request; '
                 'not an observation of hardware status, response, or USB mode',
        'section_sha256': {s['name']: s['output_sha256'] for s in image.manifest['sections']},
        'windows': windows,
        'asserted_instruction_count': len(expected),
        'conditions': [
            'IRQ callback registration via 0x51c8 succeeds and callback executes',
            'MMIO[0x3008c104] has bit 0x10',
            'event handle [c140e604] is valid and 0x19580c succeeds',
            'worker task runs; 0x1959d4 returns observed bit 0x4 in [sp+4]',
            '2fcfd0 passes [device+0x3b8]&1 guard and its request stack succeeds',
            'controller answer byte 0x14 and later FIFO/GUI guards remain unobserved',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'asserted_instructions': len(expected)}))


if __name__ == '__main__':
    main()
