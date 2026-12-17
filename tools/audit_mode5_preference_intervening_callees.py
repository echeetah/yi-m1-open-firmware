#!/usr/bin/env python3
"""Bounded A32 register/stack trace for b4880(1) before USB preference read."""
import json
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    windows = {
        'caller': (0xb1c64, 0xb1c80),
        'state_setter': (0xb4880, 0xb48a8),
        'stack_arguments': (0x2b35c, 0x2b36c),
        'stack_addresses': (0x311b54, 0x311b60),
        'main_callee': (0x312358, 0x3123ac),
        'argument_filter': (0x311b78, 0x311ba8),
        'mmio_helper': (0x313650, 0x313670),
        'zero_arguments': (0x3171f8, 0x317204),
        'dispatch_11_head': (0x31314c, 0x313178),
        'dispatch_11_tail': (0x3131c4, 0x3131e0),
        'dispatch_return_one': (0x26590, 0x26598),
        'result_from_stack': (0x7db8c, 0x7db98),
        'mmio_branch': (0x233020, 0x233058),
        'mmio_read': (0x233c6c, 0x233cb0),
        'result_unpack': (0x182e0, 0x182ec),
        'stack_result_writer': (0x311bcc, 0x311c98),
        'stack_result_return': (0xb2254, 0xb225c),
        'result_eq_test': (0x12618c, 0x126198),
        'optional_stack_write': (0x3124d8, 0x3124e4),
        'result_word_load': (0x10a424, 0x10a430),
    }
    groups = {name: im.disasm(*bounds) for name, bounds in windows.items()}
    rows = {int(row['vma'], 16): row for group in groups.values() for row in group}
    anchors = {
        0xb1c74: ('mov', 'r0, #1'),
        0xb1c78: ('bl', '#0xb4880'),
        0xb4884: ('ldr', 'r4, [pc, #0xac]'),
        0xb4890: ('bl', '#0x2b35c'),
        0xb4894: ('bl', '#0x312358'),
        0xb4898: ('bl', '#0x10a424'),
        0xb489c: ('streq', 'r0, [r4]'),
        0x2b360: ('bl', '#0x311b54'),
        0x2b364: ('mov', 'r0, #0xb'),
        0x311b54: ('add', 'r2, sp, #4'),
        0x311b58: ('mov', 'r1, sp'),
        0x312360: ('mov', 'r5, r1'),
        0x312378: ('bl', '#0x313650'),
        0x312380: ('bl', '#0x311bcc'),
        0x312388: ('streq', 'r1, [r5]'),
        0x312394: ('cmn', 'r1, #0xf'),
        0x312398: ('bl', '#0x3124d8'),
        0x313654: ('bl', '#0x3171f8'),
        0x31365c: ('bl', '#0x311b54'),
        0x313660: ('bl', '#0x31314c'),
        0x313664: ('bl', '#0x7db8c'),
        0x313668: ('bleq', '#0x233020'),
        0x313160: ('beq', '#0x3131cc'),
        0x3131d4: ('str', 'r4, [r1]'),
        0x3131d8: ('str', 'r0, [r2]'),
        0x26590: ('mov', 'r0, #1'),
        0x7db90: ('ldreq', 'r0, [sp]'),
        0x233c80: ('ldr', 'r1, [pc, #0x7e4]'),
        0x233c84: ('ldr', 'r0, [r1]'),
        0x233c88: ('tst', 'r0, #1'),
        0x233c98: ('ldr', 'r1, [pc, #0x7cc]'),
        0x233ca4: ('movne', 'r2, #1'),
        0x233ca8: ('mov', 'r0, r2'),
        0x233048: ('cmp', 'r0, #0'),
        0x23304c: ('mvnne', 'r0, #0xe'),
        0x233050: ('moveq', 'r0, #1'),
        0x182e0: ('mov', 'r1, r0'),
        0x182e4: ('mov', 'r0, r4'),
        0x311c90: ('str', 'r1, [r0, #4]'),
        0x311c94: ('b', '#0xb2254'),
        0x3124dc: ('streq', 'r0, [r5]'),
        0x10a428: ('ldreq', 'r0, [sp]'),
    }
    for address, wanted in anchors.items():
        got = rows[address]
        assert (got['mnemonic'], got['operands']) == wanted, (hex(address), got, wanted)
    assert rows[0xb4884]['literal']['u32'] == '0xc1510e84'
    assert rows[0x233c80]['literal']['u32'] == '0x300a3004'
    assert rows[0x233c98]['literal']['u32'] == '0x300a3004'
    assert rows[0x312374]['operands'] == 'r0, #0x16'
    assert rows[0x311b78]['operands'] == 'r1, r0, #1'
    assert rows[0x311b7c]['operands'] == 'r1, r1, #1'
    assert rows[0x311b9c]['operands'] == 'r1, r1, #0xd'
    assert rows[0x311ba0]['operands'] == 'r1, #5'
    assert rows[0x312370]['operands'] == '#0x312378'
    assert rows[0x313158]['operands'] == 'ip, r3, #0xb'
    assert rows[0x3131d0]['operands'] == 'r0, #0'
    assert rows[0x233028]['operands'] == '#0x23303c'
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-intervening-callees-181.json'
    obj = {
        'scope': 'b1c74->b4880(1), normal returns, valid non-overlapping stack; no IRQ or other thread intervention modelled',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'windows': groups, 'asserted_instruction_count': len(anchors),
        'derived': {
            'b4880_call_to_312358': {'r0': '0x0b', 'r1': 'caller_sp', 'r2': 'caller_sp+4'},
            'filter_for_r0_0b': '311b78 gives r1=9; 311b9c gives r1=-4 and NE; branch goes to 312378',
            '313650_for_r0_0b': '31314c writes 11 and 0 to own stack, returns 1; 7db8c reloads 11; 233020 reads MMIO 300a3004 bit0',
            'mmio_bit_clear': '233020 returns 1',
            'mmio_bit_set': '233020 returns -15',
            'observed_write_targets': ['callee stack', 'caller stack', 'c1510e84'],
            'preference_target': 'c1401178 is not among synchronous direct write targets',
        },
    }
    out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'windows': len(groups), 'anchors': len(anchors)}))


if __name__ == '__main__':
    main()
