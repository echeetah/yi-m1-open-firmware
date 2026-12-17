#!/usr/bin/env python3
"""Read-only A32 audit of the nested 6b690 jump table in raw callback 6eccc."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x6ed80: ('bl', '#0x6eb44'),
    0x6eb78: ('mov', 'r0, #0'),
    0x6eb7c: ('bl', '#0x6b690'),
    0x6ebdc: ('bl', '#0xe76c8'),
    0x6ec18: ('bl', '#0x665e0'),
    0x6ecbc: ('mov', 'r0, #1'),
    0x6ecc0: ('bl', '#0x6f088'),
    0x6ed94: ('mov', 'r0, #0'),
    0x6ed98: ('bl', '#0x8d688'),
    0x8d688: ('mov', 'r4, lr'),
    0x8d68c: ('bl', '#0x6b690'),
    0x6d21c: ('mov', 'r0, #0'),
    0x6d220: ('bl', '#0x6b690'),
    0x6f088: ('mov', 'r6, lr'),
    0x6f08c: ('bl', '#0x6b690'),
    0x6b690: ('push', '{r4, lr}'),
    0x6b694: ('mov', 'r4, #0'),
    0x6b698: ('ldr', 'r2, [pc, #0xb58]'),
    0x6b69c: ('cmp', 'r0, #5'),
    0x6b6a0: ('bhi', '#0x6b748'),
    0x6b6a4: ('add', 'r1, pc, #4'),
    0x6b6a8: ('ldrb', 'r1, [r1, r0]'),
    0x6b6ac: ('add', 'pc, pc, r1, lsl #2'),
    0x6b6b8: ('bl', '#0x1b0d0'),
    0x6b6bc: ('b', '#0x6b740'),
    0x6b6c0: ('bl', '#0x1b0d0'),
    0x6b700: ('ldr', 'r3, [pc, #0xaf4]'),
    0x6b714: ('bl', '#0x61174'),
    0x6b72c: ('ldr', 'r0, [r2, #0x10]'),
    0x6b738: ('ldr', 'r0, [r2, #0x10]'),
    0x6b744: ('mov', 'r4, #1'),
    0x6b748: ('b', '#0xe2e8'),
    0x1b0d0: ('ldrb', 'r0, [r2]'),
    0x1b0d4: ('cmp', 'r0, #0'),
    0x1b0d8: ('mov', 'pc, lr'),
}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc),row)
        anchors.append(row)
    assert im.disasm(0x6b698,0x6b69c)[0]['literal']['u32'] == '0xc09b2cc0'
    table = im.read(0x6b6b0,6)
    assert table == bytes.fromhex('010313181e21')
    targets = [0x6b6b4 + 4*v for v in table]
    assert targets == [0x6b6b8,0x6b6c0,0x6b700,0x6b714,0x6b72c,0x6b738]
    assert all(0x6b6b8 <= v <= 0x6b738 for v in targets)
    # Direct calls inside all six target blocks and their shared local tail.
    direct_callees = []
    for row in im.disasm(0x6b6b8,0x6b74c):
        if row['mnemonic'] == 'bl' and row['operands'].startswith('#'):
            direct_callees.append(dict(pc=row['vma'],target=row['operands']))
    gui_entries = {0x32364c,0x3224d0,0x253b4,0x14e3ac,0x1499bc,0x186118,0x149c20}
    assert not any(int(x['target'][1:],16) in gui_entries for x in direct_callees)
    result = dict(
        scope='Saved nested computed jump in 6b690, plus only four named raw-callback caller paths; not a complete transitive call graph.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        table=im.span(0x6b6b0,6),
        target_base='0x0006b6b4',
        cases=[dict(key=i,offset=f'0x{v:02x}',target=f'0x{targets[i]:08x}') for i,v in enumerate(table)],
        default_target='0x0006b748',
        relevant_calls=[
            dict(pc='0x0006eb7c',key=0,path='6eccc -> 6eb44 -> 6b690'),
            dict(pc='0x0008d68c',key=0,path='6eccc -> 8d688 -> 6b690'),
            dict(pc='0x0006d220',key=0,path='6eccc -> 6eb44 -> 6d214 -> 6b690'),
            dict(pc='0x0006f08c',key=1,path='6eccc -> 6eb44 -> 6f088 -> 6b690'),
        ],
        all_six_case_direct_callees=direct_callees,
        base_initializer=im.span(0xc09b2cc0,4),
        windows={
            'callback':im.disasm(0x6ed68,0x6eda4),
            'callback_inner':im.disasm(0x6eb44,0x6eb98)+im.disasm(0x6ecb8,0x6eccc),
            'other_callers':im.disasm(0x8d688,0x8d698)+im.disasm(0x6d214,0x6d228)+im.disasm(0x6f088,0x6f098),
            'switch':im.disasm(0x6b690,0x6b74c),
            'case_zero_leaf':im.disasm(0x1b0d0,0x1b0dc),
        },
        limitations=[
            'Six computed targets and default are local, but their direct and indirect callees may have further effects.',
            'Keys 0/1 apply only to the named paths; 6b690 has many other callers.',
            'Saved initializer zero at c09b2cc0 is not a runtime measurement.',
            'No physical-button identity or dialog gate state follows from this table.',
        ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('6b690 jump: six local cases; named raw-callback paths supply only keys 0/1')


if __name__=='__main__': main()
