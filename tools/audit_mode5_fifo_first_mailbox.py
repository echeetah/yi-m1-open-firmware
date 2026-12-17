#!/usr/bin/env python3
"""Read-only A32 audit of FIFO bit 8 and a non-mailbox dequeue witness."""

import json
from pathlib import Path

from trusted_image import Image


def main():
    image = Image()
    windows = {
        'worker_start': image.disasm(0x2F6A48, 0x2F6A54),
        'startup_0101_seed': image.disasm(0x2F6348, 0x2F6364)
                             + image.disasm(0x2F678C, 0x2F679C)
                             + image.disasm(0x2F67C4, 0x2F67D4)
                             + image.disasm(0x2F6804, 0x2F6814),
        'fifo_admission_and_count': image.disasm(0x2F6070, 0x2F60B0)
                                    + image.disasm(0x2F6100, 0x2F612C),
        'non_mailbox_pop': image.disasm(0x2F7270, 0x2F72B0),
        'pop_body': image.disasm(0x2F6894, 0x2F692C),
        'answer_14_producer': image.disasm(0x2FD01C, 0x2FD034)
                              + image.disasm(0x2FD078, 0x2FD084),
        'mailbox_pop': image.disasm(0x2F692C, 0x2F69C4),
        'first_message_gate': image.disasm(0x26024, 0x2604C)
                              + image.disasm(0x30AB50, 0x30AB5C),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0x2F6A4C: ('bl', '#0x2f6130'),
        0x2F635C: ('ldreq', 'r4, [pc, #0x3a4]'),
        0x2F678C: ('ldr', 'r1, [pc, #-0xb0]'),
        0x2F6794: ('orr', 'r4, r1, r0, lsr #16'),
        0x2F67C4: ('cmp', 'r8, #0'),
        0x2F67C8: ('beq', '#0x2f67e8'),
        0x2F6810: ('bl', '#0x2f6070'),
        0x2F6084: ('ldr', 'r5, [r4, #0x3bc]'),
        0x2F608C: ('tst', 'r5, #8'),
        0x2F6094: ('ldr', 'r6, [pc, #0x648]'),
        0x2F609C: ('cmp', 'r6, r5, lsl #16'),
        0x2F60A0: ('bne', '#0x2f612c'),
        0x2F60A8: ('orr', 'r5, r5, #8'),
        0x2F60AC: ('str', 'r5, [r4, #0x3bc]'),
        0x2F6100: ('ldrb', 'r5, [r4, #0x10e]'),
        0x2F6104: ('cmp', 'r5, #0x40'),
        0x2F6120: ('strblo', 'r0, [r4, #0x10e]'),
        0x2F7274: ('cmp', 'r1, #0x38'),
        0x2F7278: ('bne', '#0x2f72b0'),
        0x2F728C: ('bl', '#0x2f6894'),
        0x2F68A4: ('ldrb', 'r0, [r4, #0x10e]'),
        0x2F68EC: ('strb', 'r0, [r4, #0x10e]'),
        0x2F6928: ('b', '#0x24c4c'),
        0x2FD028: ('cmp', 'r2, #0x11'),
        0x2FD02C: ('bne', '#0x2fd078'),
        0x2FD080: ('bl', '#0x2f6070'),
        0x2F697C: ('bl', '#0x2f6894'),
        0x2F69BC: ('bl', '#0x11b9f0'),
        0x2F69C0: ('bl', '#0x199894'),
        0x2602C: ('bl', '#0x30ab50'),
        0x26030: ('bne', '#0x26048'),
        0x26040: ('bl', '#0x25d98'),
        0x30AB50: ('ldr', 'r0, [r4, #0x10]'),
    }
    for addr, wanted in expected.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(addr), row, wanted)
    for addr, value in {0x2F635C: 0x02018054,
                        0x2F678C: 0x01010000,
                        0x2F6094: 0x01010000}.items():
        assert rows[addr]['literal']['u32'] == f'0x{value:08x}'
    pop_callers = image.branch_candidates([0x2F6894])['0x002f6894']
    assert [row['vma'] for row in pop_callers] == [
        '0x002f697c', '0x002f728c', '0x002fae40']
    # Local direct window only: the dequeue function has no explicit +0x3bc store.
    assert not [row for row in windows['pop_body']
                if row['mnemonic'].startswith('str') and '#0x3bc' in row['operands']]
    module_stores = [row for row in image.disasm(0x2F5000, 0x300000)
                     if row['mnemonic'].startswith('str') and '#0x3bc' in row['operands']]
    evidence = {
        'scope': 'conditional first-mailbox compatibility witness, not runtime proof',
        'section_sha256': {s['name']: s['output_sha256'] for s in image.manifest['sections']},
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'direct_a32_pop_callers': pop_callers,
        'bounded_module_direct_str_to_plus_3bc': module_stores,
        'logical_witness': [
            'Assume first-message gate zero, FIFO count zero, bit8 initially zero.',
            'If startup snapshot yields 01 01 and r8=0, 2f6070 sets bit8 then queues 01 01.',
            'If command 0x38 reaches 2f728c, its dequeue removes 01 01 without a direct mailbox call in this local function.',
            'If a later 0x74 answer yields 01 04 and bit8 remains set, 2f6070 can queue 01 04.',
            'If worker bit0x10 invokes 2f692c before any other mailbox send, 01 04 can be its first delivered record.',
        ],
        'limitations': [
            'The assumed MMIO values, command 0x38, answer 0x14, scheduling and gate state are unobserved.',
            'No global writer or alias census for bit8, FIFO, or first-message gate is claimed.',
            'The non-mailbox dequeue may have indirect effects through its caller or callee.',
            'This does not prove preference survives late guard or backend mode 5 enumerates.',
        ],
    }
    path = Path(__file__).resolve().parents[1] / 'evidence/mode5-fifo-first-mailbox-194.json'
    path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(path), 'asserted_instructions': len(expected),
                      'module_direct_stores': len(module_stores)}))


if __name__ == '__main__':
    main()
