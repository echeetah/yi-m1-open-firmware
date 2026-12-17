#!/usr/bin/env python3
"""Read-only alias condition for the computed store in pre-shadow-copy timer setup."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'startup': (0xdbac, 0xdbbc),
    'timer_setup': (0x191b78, 0x191bdc),
    'packet_builder': (0x557c, 0x55b0),
    'packet_forwarder': (0xfa60, 0xfa6c),
    'timer_install': (0x55b0, 0x5654),
    'timer_ready_check': (0x14b730, 0x14b73c),
    'timer_predicate': (0x583c, 0x5874),
    'pointer_initializer': (0x54ec, 0x5510),
    'pointer_constants': (0x5aac, 0x5ae8),
    'initializer_caller': (0x232c, 0x2348),
}

ANCHORS = {
    0xdbb4: ('bl', '#0x191b78'),
    0xdbb8: ('bl', '#0xf5508'),
    0x191bac: ('mov', 'r1, sp'),
    0x191bb0: ('mov', 'r0, #5'),
    0x191bb4: ('bl', '#0x557c'),
    0x191bb8: ('ldr', 'r1, [sp]'),
    0x191bbc: ('mov', 'r3, #0x1d'),
    0x191bc0: ('ldr', 'r2, [pc, #0x24c]'),
    0x191bc4: ('add', 'r0, sp, #0x10'),
    0x191bc8: ('stm', 'r0, {r1, r2, r3}'),
    0x191bcc: ('bl', '#0xfa60'),
    0x191bd0: ('strh', 'r0, [sp, #0x1c]'),
    0x191bd4: ('mov', 'r0, #5'),
    0x191bd8: ('bl', '#0x55b0'),
    0x5588: ('ldrne', 'r2, [pc, #0x278]'),
    0x5594: ('stmne', 'r1, {r2, r3, ip}'),
    0x559c: ('strbne', 'r0, [r1, #0xc]'),
    0x55a0: ('strbne', 'r0, [r1, #0xd]'),
    0xfa60: ('mov', 'r1, r0'),
    0xfa64: ('mov', 'r0, #0'),
    0xfa68: ('mov', 'pc, lr'),
    0x55b4: ('ldr', 'r4, [pc, #0x240]'),
    0x55b8: ('mov', 'r5, r0'),
    0x55bc: ('bl', '#0x14b730'),
    0x55c0: ('moveq', 'r0, #5'),
    0x55c4: ('bl', '#0x586c'),
    0x55c8: ('cmp', 'r5, #8'),
    0x55cc: ('bhs', '#0x5614'),
    0x55d0: ('cmp', 'r6, #0'),
    0x55d4: ('ldrne', 'r1, [r6]'),
    0x55dc: ('beq', '#0x5614'),
    0x55e0: ('cmp', 'r1, #0x1000000'),
    0x55e4: ('bhs', '#0x5614'),
    0x55e8: ('ldrb', 'r0, [r6, #0xd]'),
    0x55ec: ('cmp', 'r0, #1'),
    0x55f0: ('ldrbne', 'r2, [r6, #0xc]'),
    0x55f4: ('cmpne', 'r2, #1'),
    0x55f8: ('beq', '#0x5614'),
    0x55fc: ('bl', '#0x583c'),
    0x5600: ('beq', '#0x5618'),
    0x5604: ('ldr', 'r3, [r6, #8]'),
    0x560c: ('cmp', 'r3, #0x6e'),
    0x5610: ('blo', '#0x5618'),
    0x5618: ('ldr', 'r3, [r4, #0x34]'),
    0x561c: ('add', 'ip, r3, r5, lsl #4'),
    0x5620: ('ldr', 'ip, [ip, #8]'),
    0x5624: ('cmp', 'ip, #0'),
    0x562c: ('popne', '{r4, r5, r6, r7, pc}'),
    0x5630: ('lsl', 'r1, r1, #8'),
    0x5634: ('orr', 'r1, r1, #0x40'),
    0x5638: ('cmp', 'r2, #0'),
    0x563c: ('movne', 'r2, #0x60'),
    0x5640: ('orr', 'r1, r1, r2'),
    0x5644: ('bl', '#0x5860'),
    0x5648: ('orr', 'r1, r0, r1'),
    0x564c: ('bic', 'r1, r1, #2'),
    0x5650: ('str', 'r1, [r3, r5, lsl #4]'),
    0x14b730: ('ldr', 'r0, [r4, #4]'),
    0x14b734: ('cmp', 'r0, #0'),
    0x14b738: ('mov', 'pc, lr'),
    0x583c: ('ldr', 'r0, [r6, #4]'),
    0x5860: ('cmp', 'r0, #0'),
    0x5864: ('movne', 'r0, #0x10'),
    0x5868: ('mov', 'pc, lr'),
    0x586c: ('popeq', '{r4, r5, r6, r7, pc}'),
    0x5870: ('mov', 'r6, r1'),
    0x54f0: ('ldr', 'r4, [pc, #0x308]'),
    0x54fc: ('add', 'r5, r4, #0x30'),
    0x5500: ('mov', 'r0, r5'),
    0x5504: ('bl', '#0x5aac'),
    0x5aac: ('ldr', 'r3, [pc, #0x40]'),
    0x5abc: ('stm', 'r0, {r3, ip}'),
    0x2340: ('bl', '#0x54ec'),
}

LITERALS = {
    0x191bc0: '0x00191b70',
    0x5588: '0x00b71b00',
    0x55b4: '0xc14de438',
    0x54f0: '0xc14de43c',
    0x5aac: '0x22810000',
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    windows = {name: image.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    for address, value in LITERALS.items():
        assert rows[address]['literal']['u32'] == value
    assert 0xc14de43c + 0x30 == 0xc14de46c
    assert 0xc14de438 + 0x34 == 0xc14de46c
    assert 0x5ffe01cc - 5 * 16 == 0x5ffe017c
    assert 0x22810000 + 5 * 16 == 0x22810050
    stored_word = ((((0x00b71b00 << 8) | 0x40) | 0x10) & ~2) & 0xffffffff
    assert stored_word == 0xb71b0050 and stored_word & 0xff == 0x50
    evidence = {
        'scope': 'selected direct path of timer setup before f5508; alias equation is conditional on runtime pointer and guards',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'asserted_literal_count': len(LITERALS),
        'windows': windows,
        'selected_packet': {
            'source': '191b78 local sp+0x10, if 557c accepts index 5 and nonnull sp',
            'word_0': '0x00b71b00', 'word_4': '0x00191b70', 'word_8': '0x0000001d',
            'bytes_c_d': '0x00,0x00', 'forwarded_by': 'fa60 r1=r0, r0=0',
        },
        'computed_store': {
            'site': '0x00005650', 'callsite': '0x00191bd8',
            'pointer_source': '[c14de438+0x34]=[c14de46c]',
            'index': 5, 'destination_formula': '[c14de46c] + 0x50',
            'necessary_alias_pointer_for_shadow_word': '0x5ffe017c',
            'value_if_store_executes_on_selected_packet': f'0x{stored_word:08x}',
            'low_byte_if_aliases_5ffe01cc': f'0x{stored_word & 0xff:02x}',
            'additional_guards': '[c14de438+4]!=0, [pointer+0x58]==0 and normal prior call returns',
        },
        'candidate_initializer': {
            'call': '0x2340 -> 0x54ec -> 0x5aac',
            'write': '[c14de46c]=0x22810000 via 5abc, if normal call path',
            'resulting_5650_destination_if_unmodified': '0x22810050',
            'ordering_to_191b78': 'not proved',
            'intervening_writer_census': 'not proved',
        },
        'limits': [
            'This proves a computed alias condition, not that the store executes at startup.',
            'On the selected packet this store cannot supply byte 1 even if its pointer aliases the shadow byte: low byte is 0x50.',
            'Other nested effects of 55b0, especially 5770 and code reached after 5650, are not excluded.',
            'The runtime value of c14de46c is unknown; the 54ec initializer has not been ordered before dbb4.',
            'No NVRAM source, nonzero preference, full guard survival or camera mode 5 is inferred.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'necessary_alias_pointer': '0x5ffe017c',
                      'candidate_initial_pointer': '0x22810000'}))


if __name__ == '__main__':
    main()
