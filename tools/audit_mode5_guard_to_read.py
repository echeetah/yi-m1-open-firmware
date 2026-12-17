#!/usr/bin/env python3
"""Bounded, read-only instruction anchors for USB preference guard-to-read path."""
import json
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    windows = {
        'guard_helper': (0xb1fe8, 0xb1ff8),
        'r4_reset': (0x30fa6c, 0x30fa78),
        'guard_early_exit': (0xb172c, 0xb1760),
        'caller_after_guard': (0xb1c50, 0xb1c88),
        'flag_preserving_helper': (0xb207c, 0xb2088),
        'selector_five_arguments': (0x355a5c, 0x355a68),
        'selector_setter': (0xc191c, 0xc1938),
        'other_state_zero': (0xb48a8, 0xb48b8),
        'other_state_zero_store': (0x1c990, 0x1c998),
        'other_state_one': (0xb4880, 0xb48a8),
        'stack_pointer_setup': (0x2b35c, 0x2b36c),
        'stack_pointer_helper': (0x311b54, 0x311b60),
        'stack_or_indirect_callee': (0x312358, 0x3123ac),
        'other_state_result': (0x10a424, 0x10a430),
        'pre_read_store': (0xb2064, 0xb2070),
        'preference_read_and_dispatch': (0xb1930, 0xb19d4),
        'positive_one_writer_control': (0xc19e4, 0xc19f0),
    }
    rows = {name: im.disasm(*bounds) for name, bounds in windows.items()}
    by_address = {int(row['vma'], 16): row for group in rows.values() for row in group}
    expected = {
        0x30fa6c: ('mov', 'r4, #0'),
        0xb1754: ('strbeq', 'r6, [r1, #0xc]'),
        0xb1758: ('moveq', 'r0, #1'),
        0xb1c54: ('bl', '#0xb172c'),
        0xb1c58: ('movs', 'r4, r0'),
        0xb1c60: ('beq', '#0xb1c84'),
        0xb1c64: ('bl', '#0x355a5c'),
        0xb1c68: ('bl', '#0xc191c'),
        0xb1c70: ('bl', '#0xb48a8'),
        0xb1c78: ('bl', '#0xb4880'),
        0xb1c7c: ('bl', '#0xb1930'),
        0x355a5c: ('mov', 'r1, #5'),
        0x355a60: ('mov', 'r0, #1'),
        0xc1930: ('strne', 'r1, [r2]'),
        0x1c990: ('strne', 'r0, [r1]'),
        0xb489c: ('streq', 'r0, [r4]'),
        0xb2068: ('strb', 'r0, [r3]'),
        0xb1940: ('ldrb', 'r0, [r3, #0xc]'),
        0xb194c: ('blo', '#0xb19a8'),
        0xb1950: ('beq', '#0xb197c'),
        0xb19a0: ('mov', 'r0, #5'),
        0xb19c0: ('mov', 'r0, #4'),
        0xb19c4: ('bl', '#0xb4cf0'),
        0xc19ec: ('strb', 'r0, [r1, #0xc]'),
    }
    for address, want in expected.items():
        got = by_address[address]
        assert (got['mnemonic'], got['operands']) == want, (hex(address), got, want)
    for address, value in {
        0xb174c: 0xc140116c,
        0xc191c: 0xc09b5214,
        0xb48a8: 0xc1510e88,
        0xb4884: 0xc1510e84,
        0xb1934: 0xc14c76df,
        0xb193c: 0xc140116c,
        0xc19e4: 0xc140116c,
    }.items():
        assert int(by_address[address]['literal']['u32'], 16) == value
    assert by_address[0xb207c]['mnemonic'] == 'lsleq'
    assert by_address[0xb2080]['mnemonic'] == 'asreq'
    assert by_address[0xb2064]['operands'] == 'r0, #0'
    assert by_address[0xb1c6c]['operands'] == 'r0, #0'
    assert by_address[0xb1c74]['operands'] == 'r0, #1'
    assert by_address[0xb19a8]['mnemonic'] == 'ldr'
    assert by_address[0xb19a8]['literal']['u32'] == '0xc14c76df'
    assert by_address[0xb19b0]['operands'] == 'r4, [r2]'
    result = {
        'scope': 'Early-success guard and direct call sequence until b1930 preference read; nested indirect side effects and concurrent IRQ writes are not excluded.',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'windows': rows,
        'asserted_instruction_count': len(expected),
        'asserted_literals': 7,
        'derived': {
            'guard_success_register_value': 1,
            'guard_success_direct_runtime_preference_write': 0,
            'selector_setter_arguments_after_success': {'r0': 1, 'r1': 5},
            'selector_target': '0xc09b5214',
            'pre_read_other_direct_store_targets': ['0xc1510e88', '0xc1510e84', '0xc14c76df'],
            'b1930_read_target': '0xc1401178',
            'b1930_when_read_is_zero': 'b19a8 -> b19c0 r0=4 -> b19c4 b4cf0',
            'b1930_when_read_is_one': 'b197c -> b19a0 r0=5 -> b19c4 b4cf0, conditional on intervening callees',
        },
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-guard-to-read-180.json'
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'windows': len(rows), 'instruction_anchors': len(expected)}))


if __name__ == '__main__':
    main()
