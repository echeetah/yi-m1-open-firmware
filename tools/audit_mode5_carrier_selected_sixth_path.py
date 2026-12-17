#!/usr/bin/env python3
"""Bound 423098 for the selected 355f44 input, without running firmware."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3dde54: ('mov','r0, #1'),
    0x3dde58: ('strb','r0, [r1]'),
    0x3dde5c: ('ldr','r1, [pc, #0x36c]'),
    0x3df6bc: ('mov','r0, #1'),
    0x3df6c0: ('strb','r0, [r1]'),
    0x3df6c4: ('ldr','r1, [pc, #0x1d0]'),
    0x3d7914: ('ldrb','r0, [sp, #1]'),
    0x3d7918: ('add','r1, sp, #0x580'),
    0x3d791c: ('bl','#0x22f3e8'),
    0x3d7924: ('ldrb','r0, [sp, #1]'),
    0x3d7928: ('add','r1, sp, #0x580'),
    0x3d792c: ('bl','#0x423098'),
    0x423098: ('push','{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x42309c: ('sub','sp, sp, #0xec'),
    0x4230a0: ('mov','sl, r2'),
    0x4230ac: ('mov','r3, r0'),
    0x4230b8: ('cmp','r3, #1'),
    0x4230bc: ('bne','#0x42318c'),
    0x4230c4: ('ldrb','r0, [r1, #1]'),
    0x4230c8: ('ldrb','r1, [r1]'),
    0x4230cc: ('str','r0, [sp, #0x28]'),
    0x4230d0: ('cmp','r1, #0'),
    0x4230d4: ('bne','#0x423124'),
    0x4230dc: ('add','r0, sp, #0xac'),
    0x4230e0: ('mov','r2, #0x40'),
    0x4230e4: ('bl','#0x18dbb0'),
    0x4230ec: ('add','r0, sp, #0x6c'),
    0x4230f0: ('mov','r2, #0x3c'),
    0x4230f4: ('bl','#0x18dbb0'),
    0x423100: ('add','r4, sp, #0x2c'),
    0x42310c: ('mov','r0, r4'),
    0x423110: ('mov','r2, #0x3c'),
    0x423114: ('bl','#0x18dbb0'),
    0x42311c: ('str','r1, [r4, #0x3c]'),
    0x423120: ('b','#0x423cf0'),
    0x423cf0: ('ldr','r1, [sp, #0xac]'),
    0x423cf4: ('str','r1, [sl, #0x3a4]'),
    0x423e68: ('ldrb','r0, [sp, #3]'),
    0x423e70: ('cmp','r0, #1'),
    0x423e84: ('beq','#0x423e98'),
    0x423e9c: ('str','r1, [sl, #0x470]'),
    0x423ea0: ('str','r1, [sl, #0x474]'),
    0x423ea4: ('str','r1, [sl, #0x478]'),
    0x423ea8: ('str','r2, [sl, #0x14]'),
    0x423eb0: ('add','sp, sp, #0xec'),
    0x423eb4: ('pop','{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    0x3d7958: ('cmp','r6, #0x17'),
    0x3d7968: ('blne','#0x3e669c'),
    0x3d796c: ('bl','#0x3d5d40'),
    0x3d7970: ('bl','#0x41daec'),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image();anchors=[]
    for a,expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert im.u32(0x3dde5c+8+0x36c)==0xc09e38b8
    assert im.u32(0x3df6c4+8+0x1d0)==0xc09e39c0
    sources={f'0x{a:08x}':im.read(a,8).hex() for a in (0xc09e38b8,0xc09e39c0)}
    assert set(sources.values())=={'0010000000000000'}
    # These eight bytes copied to parent_sp+0x580 give selector-1 branch
    # r1[0]=0 and r1[1]=0x10. The first three callees' output ends before
    # +0x580, per the independently linked 246 evidence.
    assert im.read(0xc09e38b8,8)[0]==0
    assert im.read(0xc09e38b8,8)[1]==0x10
    assert 4+0x534<0x580
    early=im.disasm(0x4230b8,0x423124)
    early_calls=[x for x in early if x['mnemonic']=='bl']
    assert [x['vma'] for x in early_calls]==[
        '0x004230e4','0x004230f4','0x00423114']
    early_stores=[x for x in early if x['mnemonic'].startswith(('str','stm'))]
    assert [x['vma'] for x in early_stores]==[
        '0x004230cc','0x00423104','0x0042311c']
    # 23104 writes local_sp+0xa8, while 2311c uses r4=local_sp+0x2c.
    assert all(x['vma']!='0x0042311c' or x['operands']=='r1, [r4, #0x3c]'
               for x in early_stores)
    assert 0x2c+0x3c+4<=0xec
    assert max(0xac+0x40,0x6c+0x3c,0x2c+0x3c+4)<=0xec
    tail=im.disasm(0x423cf0,0x423eb8)
    tail_stores=[x for x in tail if x['mnemonic'].startswith(('str','stm'))]
    assert len(tail_stores)==52
    assert all('[sl, #' in x['operands'] for x in tail_stores)
    offsets=[int(x['operands'].split('[sl, #',1)[1].split(']',1)[0],0)
             for x in tail_stores]
    assert min(offsets)==0x14 and max(offsets)==0x478
    assert 4+0x478+4<0x6a8
    prior244=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-callback-prefix-244-v2.json'
    prior246=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-first-five-callees-246-v7.json'
    prior249=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-zero-divisor-witness-249-v2.json'
    evidence=dict(
        scope='selected 355f44 input and unchanged callback table/source bytes; 423098 selector-1 first-byte-zero path only',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        predecessor_244_v2_sha256=sha(prior244.read_bytes()),
        predecessor_246_v7_sha256=sha(prior246.read_bytes()),
        local_zero_witness_249_v2_sha256=sha(prior249.read_bytes()),
        anchors=anchors,source_eight_bytes=sources,
        selected_423098_selector=1,selected_input_first_byte=0,
        selected_input_second_byte=0x10,
        selected_calls=[x['vma'] for x in early_calls],
        selected_own_early_stores=early_stores,
        tail_store_count=len(tail_stores),
        tail_sl_offset_min=min(offsets),tail_sl_offset_max=max(offsets),
        selected_path_division_calls=0,
        limits=[
            'Saved .data source bytes and callback table are assumed unchanged at runtime; their physical RAM values were not measured.',
            'Only the selected 355f44 input is bounded; other callers and selector-2 inputs may reach the zero-divisor witness.',
            'The following object-dependent 3e669c may still write object+0x148; c146f728 at 3d796c is not yet proved.',
            'Asynchronous writes, unusual stack aliasing and indirect entry into the middle of 423098 are outside this static path.',
            'No camera or firmware code was executed.',
        ],
    )
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'selected_division_calls':0,
                      'selected_copy_calls':3,'tail_stack_stores':len(tail_stores)}))


if __name__=='__main__':main()
