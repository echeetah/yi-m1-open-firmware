#!/usr/bin/env python3
"""Check one bounded writer of the storage parent gate in trusted bytes."""
import json
import sys
from pathlib import Path

from trusted_image import Image


ANCHORS = {
    0x1c328c: ('ldr', 'r5, [pc, #0xfc]', 0xc144f21c),
    0x1c32a0: ('add', 'r4, r5, #0x2a4', None),
    0x1c32c0: ('mov', 'r0, r4', None),
    0x1c32c4: ('mov', 'r2, #0x250', None),
    0x1c32c8: ('mov', 'r1, #0', None),
    0x1c32cc: ('bl', '#0x1b0794', None),
    0x1bfee8: ('bl', '#0x1c3a48', None),
    0x1c3a4c: ('ldr', 'r5, [pc, #-0x1c0]', 0xc144f21c),
    0x1c3a50: ('mov', 'r6, r1', None),
    0x1c3a54: ('ldrb', 'r0, [r5, #0x2d6]', None),
    0x1c3a58: ('add', 'r4, r5, #0x2a4', None),
    0x1c3a5c: ('cmp', 'r0, #3', None),
    0x1c3a60: ('bhs', '#0x1c3a6c', None),
    0x1c3a64: ('cmp', 'r0, #1', None),
    0x1c3a68: ('bne', '#0x1c3a80', None),
    0x1c3a6c: ('add', 'r0, r6, #1', None),
    0x1c3a70: ('bl', '#0x1f0918', None),
    0x1c3a74: ('ldrh', 'r1, [r4, #0x30]', None),
    0x1c3a78: ('cmp', 'r1, r0', None),
    0x1c3a7c: ('beq', '#0x1c3ab0', None),
    0x1c3a80: ('ldr', 'r0, [pc, #-0x248]', 0x12ac),
    0x1c3a84: ('add', 'r4, r5, r0', None),
    0x1c3aac: ('popne', '{r4, r5, r6, r7, sl, pc}', None),
    0x1c3ab0: ('ldrb', 'r0, [r6]', None),
    0x1c3ab4: ('cmp', 'r0, #0', None),
    0x1c3ab8: ('cmpne', 'r0, #2', None),
    0x1c3abc: ('beq', '#0x1c3b84', None),
    0x1c3ac0: ('ldrb', 'r0, [r4, #8]', None),
    0x1c3ac4: ('cmp', 'r0, #0', None),
    0x1c3ac8: ('bne', '#0x1c3b3c', None),
    0x1c3ad0: ('mov', 'r0, #8', None),
    0x1c3ad4: ('strb', 'r0, [r4, #8]', None),
    0x1c3ad8: ('add', 'r0, r5, #8', None),
    0x1c3adc: ('bl', '#0x1f0b58', None),
    0x1fdf28: ('ldr', 'r0, [r4, #8]', None),
    0x1fdf30: ('beq', '#0x1fe25c', None),
    0x1fdf34: ('ldr', 'r0, [r0, #0x10]', None),
    0x1fdf38: ('ldr', 'r1, [r0, #0x44]', None),
    0x1fdf3c: ('blx', 'r1', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for a, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), hex(a)
        if literal is not None:
            assert int(row['literal']['u32'], 16) == literal, hex(a)
        rows.append(row)
    parent = 0xc144f21c + 0x2a4
    assert parent == 0xc144f4c0 and parent + 8 == 0xc144f4c8
    callers = im.branch_candidates([0x1c3a48])
    assert [r['vma'] for r in callers['0x001c3a48']] == ['0x001bfee8']
    result = {
        'classification': 'static conditional writer; camera untested',
        'anchors': rows,
        'direct_branch_candidates': callers,
        'derived_parent': hex(parent),
        'derived_parent_plus_8': hex(parent + 8),
        'search_boundary': 'one direct caller and one conditional byte writer; the parent target requires the 0x1c3a7c branch that preserves r4, rather than the 0x1c3a80 branch that reassigns it; not a global writer census',
        'limitation': 'The byte write does not establish the full word at backend time; other writers, callback mutation, and runtime reachability remain unknown.',
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + '\n')
    print(f'checked {len(rows)} anchors and one direct-caller control')


if __name__ == '__main__':
    main()
