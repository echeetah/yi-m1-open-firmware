#!/usr/bin/env python3
"""Read-only proof of a conditional 0x3bf14 -> 0x3a500 -> row-24 callback path."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x6eb6c: ('bl', '#0x3bf14'),
    0x3bf18: ('ldr', 'r5, [pc, #0x2a0]'),
    0x3bf1c: ('bl', '#0x2fe9d8'),
    0x2fe9d8: ('ldr', 'r0, [r5]'),
    0x2fe9dc: ('cmp', 'r0, #2'),
    0x3bf20: ('ldreq', 'r1, [pc, #0x29c]'),
    0x3bf24: ('bl', '#0x18c68'),
    0x18c68: ('ldrbeq', 'r0, [r1]'),
    0x18c6c: ('cmpeq', 'r0, #1'),
    0x3bf28: ('bne', '#0x3bf88'),
    0x3bf2c: ('ldr', 'r1, [pc, #0x294]'),
    0x3bf30: ('bl', '#0xb21bc'),
    0xb21bc: ('ldrsb', 'r0, [r1]'),
    0xb21c0: ('cmp', 'r0, #0'),
    0x3bf34: ('beq', '#0x3bf88'),
    0x3bf38: ('bl', '#0x3a3f0'),
    0x3a3f4: ('ldr', 'r4, [pc, #0xa64]'),
    0x3a3f8: ('bl', '#0x320aec'),
    0x320aec: ('ldr', 'r0, [r4, #0x18]'),
    0x320af0: ('cmp', 'r0, #0'),
    0x3bf3c: ('bne', '#0x3bf5c'),
    0x3bf48: ('bl', '#0x3a424'),
    0x3a428: ('str', 'r0, [r4, #0x18]'),
    0x3bf4c: ('bl', '#0x3f16c'),
    0x3bf50: ('bl', '#0x3a43c'),
    0x3a43c: ('ldr', 'r1, [pc, #0xa14]'),
    0x3a440: ('str', 'r0, [r4, #0x1c]'),
    0x3a444: ('str', 'r1, [r4, #0x10]'),
    0x3bf54: ('bl', '#0x3c3e8'),
    0x3c3f0: ('bl', '#0x3a4b0'),
    0x3a4b0: ('strh', 'r1, [r4, #0x20]'),
    0x3a4cc: ('strhne', 'r1, [r4, #0x20]'),
    0x3bf58: ('bl', '#0x3c498'),
    0x3c4a0: ('str', 'r0, [r4, #0x24]'),
    0x3bf5c: ('ldr', 'r0, [r5]'),
    0x3bf60: ('cmp', 'r0, #0xe7'),
    0x3bf64: ('beq', '#0x3bf88'),
    0x3bf68: ('bl', '#0x3c4c4'),
    0x3c4c4: ('ldr', 'r2, [r4, #0x10]'),
    0x3c4c8: ('mov', 'r1, #0'),
    0x3bf6c: ('mov', 'r0, #0x18'),
    0x3bf70: ('blx', 'r2'),
    0x3a504: ('bl', '#0x3a3e0'),
    0x3a3e0: ('ldr', 'r4, [pc, #0xa78]'),
    0x3a3e4: ('mov', 'r5, r0'),
    0x3a3e8: ('ldr', 'r0, [r4, #0x18]'),
    0x3a508: ('bl', '#0x3c570'),
    0x3c570: ('mov', 'r6, r1'),
    0x3c574: ('cmp', 'r0, #0'),
    0x3a50c: ('bne', '#0x3a554'),
    0x3a554: ('ldrh', 'r2, [r4, #0x20]'),
    0x3a55c: ('cmp', 'r5, r2'),
    0x3a560: ('bhs', '#0x3a56c'),
    0x3a570: ('ldr', 'r1, [r4, #0x1c]'),
    0x3a574: ('add', 'r1, r1, r5, lsl #3'),
    0x3a578: ('ldr', 'r1, [r1, #4]'),
    0x3a57c: ('cmp', 'r1, #0'),
    0x3a580: ('movne', 'r0, r6'),
    0x3a584: ('blxne', 'r1'),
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
    literals = {f'0x{pc:08x}': im.disasm(pc, pc+4)[0]['literal'] for pc in
                (0x3bf18, 0x3bf20, 0x3bf2c, 0x3a3f4, 0x3a424, 0x3f16c, 0x3a43c)}
    assert literals['0x0003bf18']['u32'] == '0xc14010f0'
    assert literals['0x0003bf20']['u32'] == '0xc14c76be'
    assert literals['0x0003bf2c']['u32'] == '0xc14c76c7'
    assert literals['0x0003a3f4']['u32'] == '0xc1414ce4'
    assert literals['0x0003a424']['u32'] == '0x00528c5c'
    assert literals['0x0003f16c']['u32'] == '0x0052a444'
    assert literals['0x0003a43c']['u32'] == '0x0003a500'
    table = [dict(index=i, address=f'0x{0x52a444+i*8:08x}', key=im.u32(0x52a444+i*8),
                  callback=im.u32(0x52a448+i*8)) for i in range(28)]
    assert [r['key'] for r in table] == list(range(27)) + [0xffff]
    assert table[24]['callback'] == 0x3f8bc
    result = {
        'scope': 'Conditional 0x6eb6c -> 0x3bf14 -> 0x3a500 -> row 24',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'literals': literals, 'table': table,
        'branch_model': {
            'entry_conditions': '[c14010f0]=2, [c14c76be]=1, signed [c14c76c7]!=0',
            'initialize_if': '[c1414ce4+0x18]=0 at 0x320af0',
            'initialized_fields': {'+0x18':'0x00528c5c','+0x10':'0x0003a500','+0x1c':'0x0052a444','+0x20':27},
            'late_condition': '[c14010f0]!=0xe7 at 0x3bf60 (must survive intervening calls)',
            'outer_call': '0x3bf70 r0=0x18 r1=0 r2=[c1414ce4+0x10]=0x3a500',
            'inner_call': '0x3a500 selector 24 < count 27, row 24 callback 0x3f8bc; r0=0 from r6'
        },
        'limitations': [
            'The path assumes all intermediate helpers return normally and do not alter the stated RAM fields unexpectedly.',
            'The 0x3a500 wrapper has its own initialization side effects on other paths; only this nonzero +0x18 branch skips them.',
            'The row callback 0x3f8bc is a local predicate in prior evidence, but this does not classify earlier or later 0x3bf14 callees.',
            'Saved table contents and callback pointers are not live camera RAM observations.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; 28 table rows; selected callback 0x3f8bc')


if __name__ == '__main__':
    main()
