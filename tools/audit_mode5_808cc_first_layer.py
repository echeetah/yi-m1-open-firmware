#!/usr/bin/env python3
"""Read-only direct store/call census for three early 808cc callees."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'caller_selected_calls': (0x808d8, 0x808e8),
    'caller_80534': (0x80944, 0x80958),
    'caller_b0ddc': (0x80a64, 0x80a80),
    '74244_body': (0x74244, 0x74374),
    '74244_epilogue': (0x28c64, 0x28c6c),
    '80534_body': (0x80534, 0x808cc),
    'b0ddc_body': (0xb0ddc, 0xb0e0c),
}

ANCHORS = {
    0x808e0: ('bl', '#0x74244'),
    0x80948: ('mov', 'r0, #0'),
    0x8094c: ('bl', '#0x80534'),
    0x80a6c: ('ldrb', 'r0, [r1, #0x31]'),
    0x80a70: ('bl', '#0xb0ddc'),
    0x74244: ('push', '{r4, r5, lr}'),
    0x7434c: ('ldr', 'r0, [pc, #0x3a4]'),
    0x74350: ('str', 'r4, [r0]'),
    0x74370: ('b', '#0x28c64'),
    0x28c64: ('add', 'sp, sp, #0x28'),
    0x28c68: ('pop', '{r4, r5, pc}'),
    0x80534: ('push', '{r4, r5, r6, r7, lr}'),
    0x80538: ('sub', 'sp, sp, #0x94'),
    0x80578: ('stm', 'sp, {r1, r2}'),
    0x805bc: ('str', 'r0, [sp, #0x8c]'),
    0x805d0: ('str', 'r0, [sp, #0x90]'),
    0x80624: ('stm', 'sp, {r1, r2}'),
    0x806dc: ('str', 'r0, [sp, #0x8c]'),
    0x806f0: ('str', 'r0, [sp, #0x90]'),
    0x80738: ('stm', 'sp, {r1, r2}'),
    0x808c4: ('add', 'sp, sp, #0x94'),
    0x808c8: ('pop', '{r4, r5, r6, r7, pc}'),
    0xb0ddc: ('mov', 'r1, r0'),
    0xb0de8: ('ldr', 'ip, [pc, #0x14c]'),
    0xb0dec: ('ldrb', 'r3, [ip, r2, lsl #4]'),
    0xb0df8: ('ldreq', 'r0, [r0, #4]'),
    0xb0e08: ('bx', 'lr'),
}

EXPECTED_STORES = {
    '74244_body': [('0x00074350', 'str', 'r4, [r0]')],
    '80534_body': [
        ('0x00080578', 'stm', 'sp, {r1, r2}'),
        ('0x000805bc', 'str', 'r0, [sp, #0x8c]'),
        ('0x000805d0', 'str', 'r0, [sp, #0x90]'),
        ('0x00080624', 'stm', 'sp, {r1, r2}'),
        ('0x000806dc', 'str', 'r0, [sp, #0x8c]'),
        ('0x000806f0', 'str', 'r0, [sp, #0x90]'),
        ('0x00080738', 'stm', 'sp, {r1, r2}'),
    ],
    'b0ddc_body': [],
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
    assert rows[0x7434c]['literal']['u32'] == '0xc141098c'
    assert rows[0x80a64]['literal']['u32'] == '0xc140116c'
    assert rows[0xb0de8]['literal']['u32'] == '0x005326c4'
    stores = {}
    calls = {}
    for name in EXPECTED_STORES:
        group = windows[name]
        stores[name] = [(r['vma'], r['mnemonic'], r['operands']) for r in group
                        if r['mnemonic'].startswith(('str', 'stm'))]
        assert stores[name] == EXPECTED_STORES[name], (name, stores[name])
        calls[name] = [{'vma': r['vma'], 'target': r['operands']} for r in group
                       if r['mnemonic'] == 'bl']
    assert {k: len(v) for k, v in calls.items()} == {
        '74244_body': 17, '80534_body': 48, 'b0ddc_body': 0}
    evidence = {
        'scope': 'direct own-body stores and direct BL callsites only; nested effects not classified',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'direct_stores': stores,
        'direct_bl_callsites': calls,
        'deduction': '74244 own store targets c141098c; 80534 own stores are stack-relative; b0ddc has no own store or BL',
        'limits': [
            '74244 has 17 direct BL sites and 80534 has 48; their callees are not proven free of preference writes.',
            '80534 calls pointer-writing 7fe28 three times with stack output arguments; a full callee effect audit is still needed.',
            'This does not establish preservation of c1401178 through 808cc or the full guard.',
            'No camera execution or NVRAM provenance was observed.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'stores': {k: len(v) for k, v in stores.items()},
                      'calls': {k: len(v) for k, v in calls.items()}}))


if __name__ == '__main__':
    main()
