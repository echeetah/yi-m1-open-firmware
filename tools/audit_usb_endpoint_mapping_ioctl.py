#!/usr/bin/env python3
"""Bounded offline audit of controller endpoint-map ioctl 0x2a."""
import json
import struct
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    windows = {
        'mode_branch': (0x2fdfc8, 0x2fe030),
        'ioctl_front': (0x3eaf6c, 0x3eafb0),
        'ioctl_dispatch': (0x42c798, 0x42c7e4),
        'binary_search': (0x18e764, 0x18e7b4),
        'ioctl_target': (0x42c904, 0x42c920),
        'map_writer': (0x2ee5f8, 0x2ee654),
        'map_reader': (0x2ed674, 0x2ed684),
    }
    groups = {name: im.disasm(*bounds) for name, bounds in windows.items()}
    rows = {int(row['vma'], 16): row for group in groups.values() for row in group}
    expected = {
        0x2fdfd0: ('mov', 'r0, #5'),
        0x2fdfd4: ('bl', '#0x2ff564'),
        0x2fdfe4: ('b', '#0x2fe02c'),
        0x2fdfec: ('mov', 'r4, #1'),
        0x2fdffc: ('mov', 'r1, #0x2a'),
        0x2fe000: ('strh', 'r0, [sp]'),
        0x2fe004: ('mov', 'r0, #8'),
        0x2fe008: ('bl', '#0x3eaf6c'),
        0x2fe018: ('mov', 'r1, #0x2a'),
        0x2fe01c: ('strh', 'r0, [sp]'),
        0x2fe020: ('mov', 'r0, #8'),
        0x2fe024: ('bl', '#0x3eaf6c'),
        0x3eafa0: ('add', 'r2, sp, #8'),
        0x3eafa8: ('bl', '#0x42c798'),
        0x42c7cc: ('mov', 'r1, #0x17'),
        0x42c7d0: ('bl', '#0x18e764'),
        0x42c7dc: ('mov', 'pc, r0'),
        0x18e77c: ('ldrb', 'r4, [r0, r3]'),
        0x18e798: ('ldrheq', 'r0, [r0]'),
        0x42c904: ('ldr', 'r0, [r4]'),
        0x42c908: ('bl', '#0x2ee5f8'),
        0x2ee5f8: ('ldrb', 'r2, [r0]'),
        0x2ee600: ('ldrbne', 'r3, [r0, #2]'),
        0x2ee614: ('lsl', 'r1, r2, #4'),
        0x2ee618: ('str', 'r3, [r1, ip]!'),
        0x2ee61c: ('ldrb', 'r0, [r0, #1]'),
        0x2ee620: ('str', 'r0, [r1, #4]'),
        0x2ee628: ('str', 'r3, [r1, #0xc]'),
        0x2ee62c: ('cmp', 'r2, #1'),
        0x2ee630: ('moveq', 'r3, #0'),
        0x2ee634: ('cmpeq', 'r0, #1'),
        0x2ee648: ('streq', 'r3, [r1, #8]'),
        0x2ed674: ('ldr', 'r1, [pc, #0xe8c]'),
        0x2ed678: ('add', 'r0, r1, r0, lsl #4'),
        0x2ed67c: ('ldr', 'r0, [r0, #8]'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0x42c7c0]['literal']['u32'] == '0x0091a4c4'
    assert rows[0x2ee610]['literal']['u32'] == '0xc159c37c'
    assert rows[0x2ed674]['literal']['u32'] == '0xc159c37c'
    assert rows[0x2fdff8]['literal']['u32'] == '0x00000101'
    assert rows[0x2fe014]['literal']['u32'] == '0x00000102'
    keys = im.read(0x91a4f4, 0x17)
    matches = [i for i, b in enumerate(keys) if b == 0x2a]
    assert matches == [19]
    offset_addr = 0x91a4f4 - (2*19 + 4)
    offset = struct.unpack('<H', im.read(offset_addr, 2))[0]
    assert offset == 0x124 and 0x42c7e0 + offset == 0x42c904
    all_calls = im.branch_candidates([0x3eaf6c])['0x003eaf6c']
    assert len(all_calls) == 66
    explicit_key_calls = []
    for item in all_calls:
        call = int(item['vma'], 16)
        before = im.disasm(call - 0x10, call)
        if any(row['mnemonic'] == 'mov' and row['operands'] == 'r1, #0x2a' for row in before):
            explicit_key_calls.append(item)
    assert [x['vma'] for x in explicit_key_calls] == ['0x002fe008', '0x002fe024']
    out = Path(__file__).resolve().parents[1] / 'evidence/usb-endpoint-map-ioctl-183.json'
    obj = {
        'scope': 'exact direct A32 caller census and explicit mov r1,#0x2a within 0x10 bytes; computed keys/aliases not excluded',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'windows': groups, 'asserted_instruction_count': len(expected),
        'search_key_bytes': im.span(0x91a4f4,0x17),
        'key_2a_offset_word': im.span(offset_addr, 2),
        'all_direct_ioctl_call_count': len(all_calls),
        'explicit_key_2a_calls': explicit_key_calls,
        'mode8_input_bytes': [im.span(0x2fdff8,4), im.span(0x2fe014,4)],
        'derived': {
            'key_2a_target': '0x42c904 -> 0x2ee5f8',
            'two_explicit_registrations': ['01 01 01', '02 01 01'],
            'row1_plus8_after_first_if_executed': 0,
            'row2_plus8_after_second_if_executed': 1,
            'mode5_direct_branch': '2fdfd0 -> 2ff564 -> 2fe02c, bypasses explicit 2a calls',
        },
    }
    out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'all_calls': len(all_calls),
                      'explicit_key_2a_calls': len(explicit_key_calls)}))


if __name__ == '__main__':
    main()
