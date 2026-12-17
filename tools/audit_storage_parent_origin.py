#!/usr/bin/env python3
"""Bounded, read-only anchors for the storage parent-object provenance."""
import json
import sys
from pathlib import Path

from trusted_image import Image


ANCHORS = {
    0x1c328c: ('ldr', 'r5, [pc, #0xfc]', 0xc144f21c),
    0x1c32a0: ('add', 'r4, r5, #0x2a4', None),
    0x1c32c0: ('mov', 'r0, r4', None),
    0x1c32c4: ('mov', 'r2, #0x250', None),
    0x1c32cc: ('bl', '#0x1b0794', None),
    0x1c331c: ('ldr', 'r0, [pc, #0x138]', 0xc88),
    0x1c3320: ('add', 'r5, r5, r0', None),
    0x1c3328: ('bl', '#0x1f90c8', None),
    0x1c3330: ('mov', 'r1, r4', None),
    0x1c3334: ('mov', 'r0, r5', None),
    0x1c3338: ('blx', 'r2', None),
    0x1c3354: ('add', 'r0, r5, #0x6c', None),
    0x1c335c: ('bl', '#0x1fd078', None),
    0x1f90e0: ('bl', '#0x1f9d3c', None),
    0x1f90e4: ('ldr', 'r0, [pc, #0x260]', 0x1f9140),
    0x1f90e8: ('str', 'r0, [r4, #8]', None),
    0x1f9140: ('push', '{r4, r5, lr}', None),
    0x1f9148: ('bl', '#0x1f9dbc', None),
    0x1f9150: ('ldr', 'r2, [r4, #0x10]', None),
    0x1f915c: ('blx', 'r2', None),
    0x1f9d3c: ('push', '{r4, lr}', None),
    0x1f9d84: ('ldr', 'r3, [pc, #0x3bc]', 0x1f9e44),
    0x1f9da8: ('sub', 'r4, r4, #0x50', None),
    0x1f9dac: ('stm', 'r4, {r1, r2, r3, ip, lr}', None),
    0x1f9e3c: ('str', 'r1, [r2, #0x60]', None),
    0x1f9e44: ('push', '{r4, lr}', None),
    0x1f9e68: ('mov', 'r1, r4', None),
    0x1f9e6c: ('add', 'r0, r4, #0x6c', None),
    0x1f9e70: ('bl', '#0x1f99f0', None),
    0x1f99f0: ('mov', 'r2, r0', None),
    0x1f9a08: ('mov', 'r0, #0', None),
    0x1f9a0c: ('str', 'r0, [r2], #0xc', None),
    0x1f9a10: ('stm', 'r2, {r0, r1, r3, ip}', None),
    0x1fd078: ('push', '{r4, r5, r6, r7, sl, lr}', None),
    0x1fd07c: ('mov', 'r6, r0', None),
    0x1fd088: ('ldr', 'r1, [pc, #0xa0]', 0xc14529f8),
    0x1fd090: ('add', 'sl, r1, r0, lsl #2', None),
    0x1fd0c0: ('ldr', 'r3, [sl, #0x34]', None),
    0x1fd0c8: ('mov', 'r1, r4', None),
    0x1fd0d0: ('blx', 'r3', None),
    0x1fd108: ('cmp', 'r4, #2', None),
    0x1fd110: ('ldr', 'r2, [r6, #0x10]', None),
    0x1fd114: ('ldr', 'r2, [r2, #0x60]', None),
    0x1fd124: ('bl', '#0x1debf4', None),
    0x1dec2c: ('mov', 'r5, r2', None),
    0x1dec5c: ('str', 'r5, [r4]', None),
    0x1e041c: ('ldr', 'r0, [r4]', None),
    0x1e0420: ('bl', '#0x1fde8c', None),
    0x1fdf28: ('ldr', 'r0, [r4, #8]', None),
    0x1fdf3c: ('blx', 'r1', None),
    0x1fe318: ('bx', 'r2', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), hex(address)
        if literal is not None:
            assert int(row['literal']['u32'], 16) == literal, hex(address)
        rows.append(row)
    base = 0xc144f21c
    parent = base + 0x2a4
    obj = base + 0xc88
    node = obj + 0x6c
    assert (parent, obj, node, node + 0x10) == (
        0xc144f4c0, 0xc144fea4, 0xc144ff10, 0xc144ff20)
    candidates = im.branch_candidates([0x1fd078, 0x1debf4])
    assert [r['vma'] for r in candidates['0x001fd078']] == ['0x001c335c']
    assert [r['vma'] for r in candidates['0x001debf4']] == ['0x001fd124']
    result = {
        'classification': 'static conditional path; camera untested',
        'anchors': rows,
        'direct_branch_candidates': candidates,
        'derived_addresses': {
            'base': hex(base), 'parent': hex(parent), 'object': hex(obj),
            'embedded_node': hex(node), 'node_plus_0x10': hex(node + 0x10),
            'parent_plus_8': hex(parent + 8),
        },
        'limitation': 'The +0x60 parent pointer follows this initializer path; runtime mutation and indirect callback effects are not closed.',
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + '\n')
    print(f'checked {len(rows)} anchors and two positive direct-branch controls')


if __name__ == '__main__':
    main()
