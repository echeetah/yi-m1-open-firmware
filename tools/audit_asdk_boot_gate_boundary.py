#!/usr/bin/env python3
"""Read-only, address-bound audit of the ASDK gate boot-path boundary."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


EXPECTED = {
    0x262e0: ('ldr', 'r0, [sp, #4]'),
    0x262e4: ('tst', 'r0, #9'),
    0x262fc: ('bl', '#0x33ba8'),
    0x26300: ('beq', '#0x26324'),
    0x26314: ('ldr', 'r0, [sp, #0x10]'),
    0x26318: ('tst', 'r0, #0x100'),
    0x2631c: ('bne', '#0x26304'),
    0x26320: ('bl', '#0xb4a0c'),
    0xb4c50: ('bl', '#0x355660'),
    0xb4c54: ('bl', '#0xc191c'),
    0xb4c58: ('cmp', 'r0, #5'),
    0xb4c5c: ('beq', '#0xb4c94'),
    0xb4c60: ('ldr', 'r0, [pc, #0x124]'),
    0xb4c90: ('blne', '#0xc1938'),
    0xb4c94: ('bl', '#0x3564cc'),
    0xc191c: ('ldr', 'r2, [pc, #0x338]'),
    0xc1920: ('cmp', 'r0, #1'),
    0xc1924: ('bne', '#0xc1934'),
    0xc1934: ('b', '#0x18b78'),
    0x18b78: ('ldr', 'r0, [r2]'),
    0xb3f04: ('ldr', 'r2, [pc, #0x7c]'),
    0x18b74: ('streq', 'r1, [r2]'),
    0xb1cdc: ('bne', '#0xb1d4c'),
    0xb1ce8: ('cmp', 'r0, #1'),
    0xb1cec: ('bne', '#0xb1d4c'),
    0xb1cf0: ('bl', '#0x35566c'),
    0xb1cf4: ('bl', '#0xb3f04'),
    0xb1d4c: ('bl', '#0x35566c'),
    0xb1d50: ('bl', '#0xb3f04'),
    0x35566c: ('mov', 'r1, #6'),
    0x355670: ('mov', 'r0, #1'),
    0x25c24: ('bl', '#0x33ba8'),
    0x25c2c: ('bl', '#0xb21bc'),
    0x25c38: ('bl', '#0xb1cb0'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    anchors = {}
    for address, expected in EXPECTED.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
        anchors[f'0x{address:08x}'] = row
    assert anchors['0x000b4c60']['literal']['u32'] == '0xc09b4bbc'
    assert anchors['0x000c191c']['literal']['u32'] == '0xc09b5214'
    assert anchors['0x000b3f04']['literal']['u32'] == '0xc09b4bbc'
    assert im.u32(0xc09b4bbc) == 6
    assert im.u32(0xc09b5214) == 5
    targets = [0xb4a0c, 0xc1938, 0xb1cb0]
    callers = im.branch_candidates(targets)
    assert [r['vma'] for r in callers['0x000b4a0c']] == ['0x00026320']
    assert [r['vma'] for r in callers['0x000c1938']] == ['0x000b4c90']
    assert [r['vma'] for r in callers['0x000b1cb0']] == ['0x0001d26c', '0x00025c38']
    evidence = {
        'scope': 'offline static; direct A32 paths and canonical data initializers only',
        'image_manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'asserted_instruction_count': len(EXPECTED),
        'anchors': anchors,
        'initializers': [im.span(0xc09b4bbc, 4), im.span(0xc09b5214, 4)],
        'direct_callers': callers,
        'deduction': [
            'With control word 5 at b4c54, b4c5c jumps over the sole direct A32 call of c1938 at b4c90.',
            'At 26318 a set bit 0x100 loops to 26304; reaching 26320 requires that bit clear on this iteration.',
            'Both visible b1cb0 setter callsites supply 6, but executed boot writer is not identified.',
            'An observed ASDK identity can be consistent with the factory gate initializer 6 without a new write.',
        ],
        'limits': [
            'Does not establish initial RAM contents at the time of USB enumeration.',
            'Does not prove absence of indirect, computed, ROM, IRQ, or callee-side writes.',
            'Does not connect the reported cable-at-boot observation to an executed PC or VBUS predicate.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(EXPECTED),
                      'direct_callers': {k: len(v) for k, v in callers.items()}}))


if __name__ == '__main__':
    main()
