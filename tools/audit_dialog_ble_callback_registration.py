#!/usr/bin/env python3
"""Read-only A32 audit of the two callback registrations for GATT event 0x2305."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x19ab68: ('ldr', 'r0, [r5]'),
    0x19ab6c: ('add', 'r1, r5, #4'),
    0x19ab70: ('bl', '#0x19bed4'),
    0x19ab74: ('cmp', 'r0, #0x22'),
    0x19ab84: ('bl', '#0x19aa88'),
    0x19ab8c: ('bne', '#0x19abe4'),
    0x19bee0: ('mov', 'r6, r2'),
    0x19beec: ('movs', 'r0, r7'),
    0x19bef0: ('cmpne', 'r6, #0'),
    0x19bf10: ('bl', '#0x19beac'),
    0x19bf30: ('ldr', 'r4, [pc, #0x5bc]'),
    0x19bf34: ('bl', '#0x1b16a0'),
    0x19bf38: ('str', 'r0, [r4, #8]'),
    0x19bf3c: ('cmp', 'r0, #0'),
    0x19bf50: ('str', 'r6, [r4]'),
    0x19bf60: ('add', 'r0, r4, #0x1c'),
    0x19bf6c: ('bl', '#0x1b0794'),
    0x19bf8c: ('bl', '#0x19dc50'),
    0x19bf90: ('cmp', 'r0, #1'),
    0x19bfa8: ('bl', '#0x19de80'),
    0x19bfac: ('movs', 'r5, r0'),
    0x19bfb0: ('bne', '#0x19bfd0'),
    0x19bfc4: ('str', 'r0, [r4, #0x24]'),
    0x27b38: ('bl', '#0x19ab58'),
    0x27b3c: ('cmp', 'r0, #0'),
    0x27b40: ('bne', '#0x27bdc'),
    0x27b48: ('bl', '#0x19b2e0'),
    0x19b2f0: ('ldr', 'r0, [pc, #0x6a8]'),
    0x19b2f4: ('bl', '#0x19c804'),
    0x19c808: ('mov', 'r5, r0'),
    0x19c820: ('bl', '#0x19beac'),
    0x19c824: ('cmp', 'r0, #0'),
    0x19c82c: ('beq', '#0x19c88c'),
    0x19c830: ('ldr', 'r4, [pc, #0x208]'),
    0x19c834: ('ldr', 'r0, [r4, #0x394]'),
    0x19c838: ('tst', 'r0, #1'),
    0x19c840: ('bne', '#0x19c88c'),
    0x19c854: ('bl', '#0x1b0794'),
    0x19c858: ('bl', '#0x19f230'),
    0x19c85c: ('cmp', 'r0, #0'),
    0x19c864: ('beq', '#0x19c884'),
    0x19c868: ('ldr', 'r0, [pc, #0x1d8]'),
    0x19c86c: ('str', 'r5, [r4]'),
    0x19c870: ('bl', '#0x19f2f0'),
    0x19c874: ('movs', 'r5, r0'),
    0x19c878: ('ldreq', 'r1, [r4, #0x394]'),
    0x19c880: ('streq', 'r1, [r4, #0x394]'),
    0x19beac: ('ldr', 'ip, [pc, #0x63c]'),
    0x19beb0: ('ldr', 'r0, [ip]'),
    0x19beb4: ('cmp', 'r0, #0'),
    0x19beb8: ('ble', '#0x19bec8'),
    0x19bebc: ('ldr', 'r0, [ip, #0x1c]'),
    0x19bec0: ('cmp', 'r0, #1'),
    0x19bec8: ('mov', 'r0, #0'),
    0x19c7e4: ('bl', '#0x19beac'),
    0x19c7f4: ('tstne', 'r0, #1'),
    0x19c7fc: ('movne', 'r0, #1'),
    0x19c8a4: ('bl', '#0x19c7e0'),
    0x19c8ac: ('beq', '#0x19c8d8'),
    0x19c8b4: ('bl', '#0x19f3e4'),
    0x19c8c8: ('bic', 'r0, r0, #1'),
    0x19c8cc: ('str', 'r0, [r1]'),
    0x19f260: ('bl', '#0x1b0794'),
    0x19f2a8: ('mov', 'r0, #1'),
    0x19ee14: ('ldr', 'r1, [pc, #0x350]'),
    0x19ee18: ('ldr', 'r0, [r1]'),
    0x19f314: ('bl', '#0x19ee14'),
    0x19f31c: ('bne', '#0x19f3dc'),
    0x19f320: ('ldr', 'r5, [pc, #-0x1bc]'),
    0x19f324: ('str', 'r6, [r5, #4]'),
    0x19f340: ('bl', '#0x1e6f94'),
    0x19f348: ('bne', '#0x19f3d8'),
    0x19f354: ('bl', '#0x1e8edc'),
    0x19f35c: ('bne', '#0x19f3d8'),
    0x19f368: ('bl', '#0x1da370'),
    0x19f370: ('bne', '#0x19f3d8'),
    0x19f394: ('bl', '#0x1b51e0'),
    0x19f39c: ('bne', '#0x19f3d8'),
    0x19f3a0: ('bl', '#0x1a0d44'),
    0x19f3a8: ('moveq', 'r4, #1'),
    0x19f3ac: ('bl', '#0x1f15ec'),
    0x19f3b4: ('moveq', 'r4, #1'),
    0x19f3b8: ('bl', '#0x1f22a0'),
    0x19f3c0: ('moveq', 'r4, #1'),
    0x19f3c4: ('beq', '#0x19f3d8'),
    0x19f3cc: ('moveq', 'r0, #1'),
    0x19f3d0: ('streq', 'r0, [r5]'),
    0x19f3d8: ('bl', '#0x19f3e4'),
    0x19f3dc: ('mov', 'r0, r4'),
    0x19f45c: ('str', 'r0, [r4]'),
    0x19f730: ('ldr', 'r4, [r0, #4]'),
    0x19f794: ('cmp', 'r4, #0'),
    0x19f7a4: ('blxne', 'r4'),
    0x19c7d0: ('ldr', 'r3, [ip]'),
    0x19c7d4: ('cmp', 'r3, #0'),
    0x19c7d8: ('bxne', 'r3'),
}

LITERALS = {
    0x19bf30: 0xc1559014,
    0x19b2f0: 0x19b290,
    0x19c830: 0xc1559044,
    0x19c868: 0x19c7cc,
    0x19beac: 0xc155901c,
    0x19ee14: 0xc1559db8,
    0x19f320: 0xc1559db8,
    0x19f728: 0xc1559db8,
    0x19c7cc: 0xc1559044,
    0x19c7ec: 0xc15593d8,
    0x19c8c0: 0xc15593d8,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, value in LITERALS.items():
        row = im.disasm(pc, pc+4)[0]
        assert int(row['literal']['u32'], 16) == value, (hex(pc), row)
    callers = im.branch_candidates([0x27adc, 0x19bed4, 0x19b2e0, 0x19c804, 0x19f230, 0x19f2f0])
    assert [x['vma'] for x in callers['0x00027adc']] == ['0x000280b4']
    assert [x['vma'] for x in callers['0x0019bed4']] == ['0x0019ab70']
    assert [x['vma'] for x in callers['0x0019b2e0']] == ['0x00027b48']
    assert [x['vma'] for x in callers['0x0019c804']] == ['0x0019b2f4']
    assert [x['vma'] for x in callers['0x0019f230']] == ['0x0019c858']
    assert [x['vma'] for x in callers['0x0019f2f0']] == ['0x0019c870']
    windows = {}
    for name, start, end in (
        ('setup_caller', 0x27adc, 0x27b54),
        ('gate_setup_caller', 0x19ab58, 0x19abe8),
        ('gate_setup', 0x19bed4, 0x19bff4),
        ('outer_registration', 0x19c804, 0x19c898),
        ('outer_gate', 0x19beac, 0x19bed0),
        ('outer_active_query', 0x19c7e0, 0x19c804),
        ('outer_teardown', 0x19c898, 0x19c8e4),
        ('inner_reset', 0x19f230, 0x19f2b4),
        ('inner_registration', 0x19f2f0, 0x19f3e4),
        ('inner_cleanup', 0x19f3e4, 0x19f460),
        ('event_dispatch', 0x19f718, 0x19f7a8),
        ('trampoline', 0x19c7cc, 0x19c7e0),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Saved-code callback registration and local event dispatch; no BLE execution',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literal_values': {f'0x{pc:08x}':f'0x{value:08x}' for pc,value in LITERALS.items()},
        'aligned_immediate_branch_candidates': callers,
        'windows': windows,
        'derived_addresses': {
            'outer_callback': '0xc1559044',
            'outer_success_bit_word': '0xc15593d8',
            'inner_started_word': '0xc1559db8',
            'inner_callback': '0xc1559dbc',
            'outer_gate_first_word': '0xc155901c',
            'outer_gate_second_word': '0xc1559038',
        },
        'local_failure_example': {
            'preconditions': 'Outer gate returns nonzero, prior success bit clear, inner reset returns 1, inner started word is 0, first initializer 0x1e6f94 returns nonzero',
            'direct_stores_before_failure': ['[c1559044] = 0x19b290', '[c1559dbc] = 0x19c7cc'],
            'shown_cleanup_direct_store': '[c1559db8] = 0',
            'outer_success_bit_set': False,
            'caveat': 'Nested cleanup callees and external asynchronous writes are not modelled; this is a local code-path witness, not observed RAM.',
        },
        'limits': [
            'A32 direct-call census excludes computed calls, runtime code changes, and unknown bootloader setup.',
            'No live RAM values or ATT security decisions are measured.',
            'The dispatcher checks callback pointers, not the success bit or started word directly.',
            'The inner registration has additional initializer return gates; its success is not implied by stored callback pointers.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; two callbacks written before inner init completes; success bit is conditional')


if __name__ == '__main__':
    main()
