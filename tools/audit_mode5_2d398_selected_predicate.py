#!/usr/bin/env python3
"""Read-only proof of one coherent 2d398 predicate route in the late guard."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'guard_call_order': (0x32e90, 0x32ea0),
    'immediate_caller_return': (0x33c44, 0x33c5c),
    'preceding_status_store': (0x80c40, 0x80c54),
    'predicate': (0x2d398, 0x2d434),
    'initial_registers': (0x3a298c, 0x3a2998),
    'mode_reader_wrapper': (0xa1acc, 0xa1ae0),
    'mode_reader_initial': (0x28ff4, 0x29000),
    'mode_reader_select': (0x1b264, 0x1b294),
    'mode_reader_return': (0x1a6b0, 0x1a6b8),
    'mode_reader_result': (0x168f4, 0x168fc),
    'mode_reader_pop': (0xe2e8, 0xe2f0),
    'first_input_reader': (0x8d920, 0x8d930),
    'second_input_arguments': (0x126180, 0x12618c),
    'second_input_wrapper': (0x86160, 0x86168),
    'second_input_reader': (0x18b70, 0x18b80),
}

ANCHORS = {
    0x32e90: ('bl', '#0x808cc'),
    0x32e94: ('bl', '#0x33c44'),
    0x32e98: ('bl', '#0x2d398'),
    0x33c54: ('mov', 'r0, #3'),
    0x33c58: ('mov', 'pc, lr'),
    0x80c48: ('ldr', 'r0, [pc, #0x38]'),
    0x80c4c: ('str', 'r5, [r0, #0x30]'),
    0x3a298c: ('mov', 'r4, #0'),
    0x3a2990: ('mov', 'r6, r4'),
    0x3a2994: ('mov', 'pc, lr'),
    0x2d39c: ('bl', '#0x3a298c'),
    0x2d3a0: ('mov', 'r7, r4'),
    0x2d3a4: ('mov', 'r5, r0'),
    0x2d3a8: ('bl', '#0xa1acc'),
    0x2d3b0: ('cmp', 'r0, #1'),
    0x2d3b4: ('bne', '#0x2d3d0'),
    0x2d3c4: ('bl', '#0x9fa68'),
    0x2d3d0: ('bl', '#0x8d920'),
    0x2d3d4: ('moveq', 'r6, #1'),
    0x2d3d8: ('bl', '#0x126180'),
    0x2d3dc: ('bl', '#0x86160'),
    0x2d3e0: ('cmp', 'r0, #1'),
    0x2d3e4: ('movls', 'r7, #1'),
    0x2d3e8: ('bl', '#0xa1acc'),
    0x2d3ec: ('cmp', 'r0, #1'),
    0x2d3f0: ('ldrbeq', 'r0, [sl]'),
    0x2d3f4: ('cmpeq', 'r0, #1'),
    0x2d3f8: ('beq', '#0x2d40c'),
    0x2d3fc: ('bl', '#0xa1acc'),
    0x2d400: ('cmp', 'r0, #1'),
    0x2d404: ('ldrbeq', 'r0, [sl]'),
    0x2d408: ('cmpeq', 'r0, #0'),
    0x2d40c: ('cmpeq', 'r5, #3'),
    0x2d410: ('moveq', 'r5, #1'),
    0x2d414: ('subs', 'r5, r5, #1'),
    0x2d41c: ('bls', '#0x2d42c'),
    0x2d420: ('cmp', 'r5, #2'),
    0x2d424: ('movlo', 'r4, r7'),
    0x2d428: ('andeq', 'r4, r6, r7'),
    0x2d42c: ('mov', 'r0, r4'),
    0xa1ad0: ('bl', '#0x28ff4'),
    0xa1ad4: ('bl', '#0x1b264'),
    0xa1ad8: ('cmp', 'r0, #6'),
    0xa1adc: ('b', '#0x168f4'),
    0x28ff4: ('mov', 'r4, #0'),
    0x28ff8: ('mov', 'r0, #1'),
    0x1b264: ('ldr', 'r1, [pc, #0x3e0]'),
    0x1b268: ('ldrb', 'r1, [r1, #0xa9]'),
    0x1b26c: ('cmp', 'r0, #1'),
    0x1b270: ('bne', '#0x1b290'),
    0x1b274: ('cmp', 'r1, #8'),
    0x1b284: ('cmp', 'r1, #0xb'),
    0x1b290: ('b', '#0x1a6b0'),
    0x1a6b0: ('mov', 'r0, r1'),
    0x168f4: ('moveq', 'r4, #1'),
    0xe2e8: ('mov', 'r0, r4'),
    0x8d924: ('ldr', 'r0, [r1, #0x30]'),
    0x8d928: ('cmp', 'r0, #0'),
    0x126180: ('mov', 'r1, #0'),
    0x126184: ('mov', 'r0, #2'),
    0x86160: ('ldr', 'r2, [pc, #0x958]'),
    0x86164: ('b', '#0x18b70'),
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0x18b78: ('ldr', 'r0, [r2]'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    windows = {name: im.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    for address, expected in {
        0x80c48: '0xc1401074',
        0x1b264: '0xc1401074',
        0x86160: '0xc150fb88',
        0x8d920: '0xc1401074',
    }.items():
        assert rows[address]['literal']['u32'] == expected
    predicate = windows['predicate']
    assert all(not row['mnemonic'].startswith(('str', 'stm')) for row in predicate)
    evidence = {
        'scope': 'conditional selected route only; not a full interprocedural proof of 32e80',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'selected_state': {
            'entry_to_2d398_r0': 3,
            'chosen_mode_byte_c140111d': 0,
            'a1acc_at_all_three_calls': 0,
            'assumptions': 'normal returns, selected bytes stable during the predicate, no concurrent mutation',
            'return_equation': 'r0 = (word[c14010a4] == 0) & (word[c150fb88] <= 1 unsigned)',
            'no_direct_preference_store': True,
        },
        'context': '808cc stores computed r5 to c14010a4 at 80c4c before 33c44 returns r0=3; this audit does not derive r5',
        'limits': [
            'The chosen mode byte and two input words are not observed on the camera.',
            'Earlier 808cc callees, later 32e80 tail, async writes, and the NVRAM shadow source are not covered.',
            'This does not establish preference preservation or actual mode-5 entry.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'predicate': evidence['selected_state']['return_equation']}))


if __name__ == '__main__':
    main()
