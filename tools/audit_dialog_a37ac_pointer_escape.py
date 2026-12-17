#!/usr/bin/env python3
"""Bounded first-level source-pointer escape audit for a37ac and ab7c4."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS={
    0xa7394:('add','r0, sp, #0x3c'),
    0xa7398:('bl','#0xa37ac'),
    0xa73e0:('add','r0, sp, #0x20'),
    0xa73e4:('bl','#0xa37ac'),
    0xa37ac:('push','{r1, r4, r5, r6, r7, sl, fp, lr}'),
    0xa37b0:('bl','#0x1b17c'),
    0x1b180:('bl','#0x1b160'),
    0x1b160:('movs','r5, r0'),
    0x1b164:('mov','r6, r1'),
    0xa37bc:('ldrb','r0, [r5, #4]'),
    0xa37dc:('ldrbeq','r0, [r5, #5]'),
    0xa3804:('bl','#0x3fd808'),
    0xa3808:('mov','r0, sp'),
    0xa380c:('bl','#0xa2234'),
    0xa3810:('ldrb','r1, [r5, #5]'),
    0xa3814:('mov','r0, #1'),
    0xa3818:('bl','#0xa3724'),
    0xa389c:('ldrb','r0, [r5, #5]'),
    0xa38e8:('ldrb','r0, [r5, #4]'),
    0xa38f0:('ldrbeq','r0, [r5, #5]'),
    0x3fd808:('mov','r0, #0'),
    0x3fd80c:('str','r0, [sp]'),
    0xa3724:('push','{r4, r5, lr}'),
    0xa3730:('bl','#0x3fe510'),
    0x3fe510:('mov','r5, r0'),
    0x3fe514:('mov','r4, r1'),
    0xa223c:('bl','#0x75704'),
    0x75708:('mov','r6, r0'),
    0xa2240:('bl','#0xee04c'),
    0xa2244:('bl','#0x30ab40'),
    0x30ab40:('mov','r5, lr'),
    0xa225c:('ldr','r5, [pc, #0x664]'),
    0x3b654:('ldr','r5, [pc, #-0x7fc]'),
    0x5f07c:('bl','#0x1a360'),
    0x3cf44:('ldr','r3, [pc, #0x27c]'),
    0xa7384:('ldr','r4, [pc, #0x230]'),
    0xa73c8:('ldr','r4, [pc, #0x1ec]'),
    0xab7d0:('ldrblo','r2, [sp, r1]'),
    0xab7d4:('strblo','r2, [r4, r0, lsl #3]!'),
    0xab7d8:('ldrblo','r2, [sp, ip]'),
    0xab7dc:('strblo','r2, [r4, #1]'),
}

CALLEES=[0x1b17c,0x1f42c,0x3fd808,0xa2234,0xa3724,0x14dd24,
         0x14dc08,0x339000,0x312460,0x3b650,0x5f078,0x3cf44,
         0x310d48,0x339000]


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    anchors=[]
    for address,expected in ANCHORS.items():
        row=image.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    for address in (0xa7384,0xa73c8):
        assert image.disasm(address,address+4)[0]['literal']['u32']=='0xc15104c4'
    a37ac=image.disasm(0xa37ac,0xa3910)
    actual=[int(r['operands'][1:],16) for r in a37ac if r['mnemonic']=='bl' and r['operands'].startswith('#0x')]
    assert actual==CALLEES,(actual,CALLEES)
    assert not [r for r in a37ac if r['mnemonic'].startswith(('str','stm')) and '[r5' in r['operands']]
    ab7c4=image.disasm(0xab7c4,0xab7ec)
    assert not [r for r in ab7c4 if r['mnemonic'].startswith('str') and '[sp' in r['operands']]
    a3724=image.disasm(0xa3724,0xa37ac)
    assert not [r for r in a3724 if r['mnemonic'].startswith('str') and '[r5' in r['operands']]
    # Tiny callee bodies that consume scalar/index state, not the source pointer.
    short={name:image.disasm(a,b) for name,(a,b) in {
        'bind_source':(0x1b160,0x1b16c),
        'change_r4':(0x1f42c,0x1f438),
        'own_stack_zero':(0x3fd808,0x3fd814),
        'a3724_reset_r5':(0x3fe510,0x3fe51c),
        'a2234_reset_r5':(0x30ab40,0x30ab50),
        'scalar_inc_r2':(0x14dd24,0x14dd30),
        'scalar_inc_r3':(0x14dc08,0x14dc14),
        'scalar_inc_r4':(0x339000,0x33900c),
        'scalar_dec_r0':(0x312460,0x31246c),
        'global_r5':(0x3b650,0x3b660),
        'global_getter':(0x1a360,0x1a36c),
        'global_read':(0x3cf44,0x3cf60),
        'table_compare':(0x310d48,0x310d54),
    }.items()}
    result={'scope':'First-level pointer flow from both a37ac callers; direct source-r5 stores in a37ac/a3724 and direct source-stack stores in ab7c4. Deeper callees, global aliases and runtime state excluded.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'anchors':anchors,'a37ac_direct_callees':[f'0x{x:08x}' for x in actual],
            'a37ac_window':a37ac,'a3724_window':a3724,
            'ab7c4_window':ab7c4,'short_callees':short,
            'source_r5_direct_stores_in_a37ac_or_a3724':0,
            'source_stack_direct_stores_in_ab7c4':0}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; {len(actual)} first-level direct calls; no direct source-pointer store')


if __name__=='__main__':main()
