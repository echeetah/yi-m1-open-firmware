#!/usr/bin/env python3
"""Read-only caller/field-source audit of the +0x450 writer at 0x2dd190."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


CALLS = [
    # (call PC, local source of r1, class, additional provenance anchors)
    (0x2d58e0,0x2d58d4,'derived_pointer',[0x2d57a4,0x2d57a8,0x2d58c4]),
    (0x2d5eac,0x2d5dac,'stack_slot_pointer',[0x2d5db0,0x2d5dbc,0x2d5ea8]),
    (0x2d62a4,0x2d6298,'direct_stack',[0x2d6270,0x2d6294]),
    (0x2d65e0,0x2d64b4,'stack_slot_pointer',[0x2d64b8,0x2d64c0,0x2d65d8]),
    (0x2d6744,0x2d6738,'direct_stack',[0x2d671c,0x2d6734]),
    (0x2d6ae8,0x2d6adc,'stack_slot_pointer',[0x2d6ae4]),
    (0x2d6ffc,0x2d6ff0,'direct_stack',[0x2d6fb8,0x2d6fec]),
    (0x2d7e2c,0x2d7e20,'stack_slot_pointer',[0x2d7e28]),
    (0x2d9994,0x2d9988,'incoming_pointer',[0x2d9968,0x2d9990]),
    (0x2e0b34,0x2e0b28,'incoming_pointer',[0x2e086c,0x2e0b30]),
    (0x2e10d4,0x2e10c8,'incoming_pointer',[0x2e10c4,0x2e10d0]),
    (0x2e1444,0x2e1438,'incoming_pointer',[0x2e1388,0x2e1440]),
    (0x2e1734,0x2e1728,'incoming_pointer',[0x2e1388,0x2e1730]),
    (0x2e1a38,0x2e1a28,'incoming_pointer',[0x2e1a14,0x2e1a34]),
]
SOURCES = {
    0x2d58d4:'r1, r4', 0x2d5dac:'r1, [sp, #8]', 0x2d6298:'r1, sp',
    0x2d64b4:'r1, [sp, #8]', 0x2d6738:'r1, sp', 0x2d6adc:'r1, [sp, #8]',
    0x2d6ff0:'r1, sp', 0x2d7e20:'r1, [sp, #0xc]', 0x2d9988:'r1, r5',
    0x2e0b28:'r1, r5', 0x2e10c8:'r5, r1', 0x2e1438:'r1, r7',
    0x2e1728:'r1, r7', 0x2e1a28:'r1, r7',
}
R2 = {
    0x2d58e0:(0x2d58d8,0), 0x2d5eac:(0x2d5ea8,0x10),
    0x2d62a4:(0x2d629c,3), 0x2d65e0:(0x2d65d8,0x10),
    0x2d6744:(0x2d673c,3), 0x2d6ae8:(0x2d6ae4,0x20),
    0x2d6ffc:(0x2d6ff8,3), 0x2d7e2c:(0x2d7e28,0x20),
    0x2d9994:(0x2d998c,0x10), 0x2e0b34:(0x2e0b30,0x30),
    0x2e10d4:(0x2e10d0,1), 0x2e1444:(0x2e1440,3),
    0x2e1734:(0x2e1730,1), 0x2e1a38:(0x2e1a34,3),
}


def one(image, a): return image.disasm(a,a+4)[0]


def main():
    target=Path(sys.argv[1])
    if target.exists(): raise SystemExit('refusing to replace evidence')
    image=Image()
    pair=image.u32(0x61bb74)
    assert pair==0xc09ccc58
    assert pair+0x450==0xc09cd0a8
    assert image.u32(pair+0x45c)==0x1d01
    branches=image.branch_candidates([0x2dd118,0x2d5ea8,0x2d65d8])
    direct=[int(x['vma'],16) for x in branches['0x002dd118']]
    assert direct==[row[0] for row in CALLS]
    assert [int(x['vma'],16) for x in branches['0x002d5ea8']]==[0x2d5dbc]
    assert [int(x['vma'],16) for x in branches['0x002d65d8']]==[0x2d64c0]
    assert one(image,0x2dd120)['operands']=='r6, r1'
    assert one(image,0x2dd128)['operands']=='sl, r2'
    assert one(image,0x2dd14c)['operands']=='sl, #0x11'
    assert one(image,0x2dd150)['operands']=='#0x2dde60'
    assert one(image,0x2dd18c)['operands']=='#0x2e5594'
    assert one(image,0x2dd190)['operands']=='r0, [r6, #0x450]'
    assert one(image,0x2dd308)['operands']=='r0, [r6, #0x46c]'
    assert one(image,0x2e5594)['literal']['u32']=='0xc145fc90'
    assert [one(image,a)['operands'] for a in (0x2e5598,0x2e559c,0x2e55a0)]==[
        'r0, r0, r0, lsl #7','r0, r1, r0, lsl #2','r0, [r0, #0x16c]']
    try:
        image.location(0xc145fc90,4)
    except ValueError:
        pass  # Runtime table: its contents are absent from the three trusted sections.
    else:
        raise AssertionError('runtime table unexpectedly present in trusted sections')

    rows=[]
    for pc,source,kind,anchors in CALLS:
        call=one(image,pc)
        assert call['mnemonic']=='bl' and call['operands']=='#0x2dd118'
        assert one(image,source)['operands']==SOURCES[source]
        r2_pc,r2_value=R2[pc]
        r2_site=one(image,r2_pc)
        assert r2_site['mnemonic']=='mov' and r2_site['operands'].startswith('r2, #')
        assert int(r2_site['operands'].split('#')[1],0)==r2_value,r2_site
        rows.append({'call':call,'r1_local_source':one(image,source),'source_class':kind,
                     'r2_source':r2_site,'r2_value':r2_value,
                     'enters_field_writer_block':bool(r2_value&0x11),
                     'upstream_anchors':[one(image,a) for a in anchors],
                     'caller_window':image.disasm(pc-24,pc+4)})
    assert {k:sum(x['source_class']==k for x in rows) for k in
            ('direct_stack','stack_slot_pointer','incoming_pointer','derived_pointer')}=={
            'direct_stack':3,'stack_slot_pointer':4,'incoming_pointer':6,'derived_pointer':1}
    assert [int(x['call']['vma'],16) for x in rows if not x['enters_field_writer_block']]==[
        0x2d58e0,0x2d6ae8,0x2d7e2c]

    # Every direct B/conditional B between these PCs targets this same span.
    # Calls are permitted; the statement is conditional on their normal return.
    sequential=image.disasm(0x2dd190,0x2dd30c)
    jumps=[]
    for x in sequential:
        m=x['mnemonic']
        if m in ('b','beq','bne','bhi','bhs','blo','blt','bgt','ble','bge','bls'):
            dest=int(x['operands'].lstrip('#'),16)
            assert 0x2dd190<=dest<=0x2dd308,(x,dest)
            jumps.append(x)
        assert not (x['operands'].startswith('r6,') and m not in ('cmp','tst')),x
    result={
        'scope':'Fourteen aligned direct A32 B/BL caller encodings and normal-return local writer path; incoming pointer, stack-slot contents, indirect callers and runtime table contents are not resolved.',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'pair_descriptor':{'slot':image.span(0x61bb74,4),'gate':image.span(pair+0x450,4),
                           'next_id':image.span(pair+0x45c,4)},
        'branch_candidates':branches,'callers':rows,
        'path_from_store_to_out_of_descriptor_store':{'conditional_direct_jumps':jumps,
                  'first_store':one(image,0x2dd190),'later_store':one(image,0x2dd308),
                  'normal_return_window':sequential},
        'value_source':image.disasm(0x2e5594,0x2e55a8),
        'value_table_in_trusted_sections':False,
        'entry_and_gate':image.disasm(0x2dd118,0x2dd194),
        'other_later_stores':image.disasm(0x2ddde0,0x2dde34),
        'branch_origin_windows':image.disasm(0x2d5da0,0x2d5dc0)+
                                image.disasm(0x2d64a8,0x2d64c4),
        'derived_pointer':image.disasm(0x2d57a0,0x2d57b8)+
                          image.disasm(0x2d91fc,0x2d923c),
    }
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('14 direct callers: 3 direct stack, 4 stack-slot, 6 incoming, 1 derived; '
          '3/14 skip +0x450 block; '
          f'{len(jumps)} in-span jumps after +0x450 store')


if __name__=='__main__':main()
