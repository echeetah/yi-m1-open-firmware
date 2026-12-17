#!/usr/bin/env python3
"""Bound every direct and nested store of 3e669c to output/local stack."""

import json
import re
import sys
from collections import Counter
from pathlib import Path

import capstone

from trusted_image import Image, sha


EXPECTED_CALLS = {
    '#0x18dbb0': 8,
    '#0x3e6fb0': 2,
    '#0x3e6f48': 2,
    '#0xe193c': 1,
    '#0x3e6f18': 1,
    '#0x3e6f6c': 1,
    '#0x3e6f88': 1,
    '#0x3e6fa4': 1,
}

COPY_SITES = {
    0x3e66d0: (0x3e66c8, 'addeq', 'r0, r7, #0x278', 0x3e66cc, 'moveq', 'r2, #0x88', 0x278, 0x88),
    0x3e66e4: (0x3e66dc, 'add', 'r0, r7, #0x278', 0x3e66e0, 'mov', 'r2, #0x68', 0x278, 0x68),
    0x3e677c: (0x3e6770, 'add', 'r0, r7, #0xac', 0x3e6774, 'mov', 'r2, #0x30', 0xac, 0x30),
    0x3e6884: (0x3e6880, 'add', 'r0, r7, #0x15c', 0x3e6f8c, 'mov', 'r2, #0x40', 0x15c, 0x40),
    0x3e6990: (0x3e6988, 'add', 'r0, r7, #0x278', 0x3e698c, 'mov', 'r2, #0x70', 0x278, 0x70),
    0x3e69bc: (0x3e6958, 'add', 'r0, r7, #0x278', 0x3e695c, 'mov', 'r2, #0x84', 0x278, 0x84),
    0x3e69cc: (0x3e6958, 'add', 'r0, r7, #0x278', 0x3e695c, 'mov', 'r2, #0x84', 0x278, 0x84),
    0x3e69dc: (0x3e6958, 'add', 'r0, r7, #0x278', 0x3e695c, 'mov', 'r2, #0x84', 0x278, 0x84),
    0x3e69f8: (0x3e69f0, 'add', 'r0, r7, #0x27c', 0x3e69f4, 'mov', 'r2, #0x64', 0x27c, 0x64),
    0x3e6a1c: (0x3e6958, 'add', 'r0, r7, #0x278', 0x3e6a18, 'mov', 'r2, #0x7c', 0x278, 0x7c),
    0x3e6a3c: (0x3e6958, 'add', 'r0, r7, #0x278', 0x3e695c, 'mov', 'r2, #0x84', 0x278, 0x84),
}

PURE_HELPERS = ((0x3e6f18,0x3e6f2c),(0x3e6f48,0x3e6f58),
                (0x3e6f6c,0x3e6f78),(0x3e6fa4,0x3e6fb0),
                (0xe193c,0xe1948))
COPY_WRAPPERS = ((0x3e6f88,0x3e6f98),(0x3e6fb0,0x3e6fd0))


def calls(im, start, end):
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
    ans=[]
    for a in range(start,end,4):
        ins=next(md.disasm(im.read(a,4),a),None)
        assert ins is not None,hex(a)
        if ins.id in (capstone.arm.ARM_INS_BL,capstone.arm.ARM_INS_BLX):
            ans.append(im.disasm(a,a+4)[0])
    return ans


def writers(im,start,end,reg):
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM);md.detail=True
    result=[]
    for a in range(start,end,4):
        ins=next(md.disasm(im.read(a,4),a),None)
        assert ins is not None,hex(a)
        if reg in ins.regs_access()[1]:result.append(a)
    return result


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image();anchor_rows={}
    def anchor(a,m,o):
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==(m,o),row
        anchor_rows[f'0x{a:08x}']=row
    anchor(0x3e669c,'push','{r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}')
    anchor(0x3e66a0,'sub','sp, sp, #0x14')
    anchor(0x3e66a4,'mov','r7, r1')
    anchor(0x3e66ac,'ldr','r8, [r2, #0x44]')
    anchor(0x3e66d4,'b','#0x3e68bc')
    anchor(0x3e68bc,'ldr','r0, [sp, #0x14]')
    anchor(0x3e68f4,'ldr','r2, [sp, #0x14]')
    anchor(0x3e6a70,'b','#0x34b2c8')
    anchor(0x34b2c8,'add','sp, sp, #0x14')
    anchor(0x34b2cc,'pop','{r2, r4, r5, r6, r7, r8, sb, sl, fp, pc}')
    anchor(0x3d7958,'cmp','r6, #0x17')
    anchor(0x3d795c,'movne','r2, r4')
    anchor(0x3d7960,'addne','r1, sp, #4')
    anchor(0x3d7964,'movne','r0, r6')
    anchor(0x3d7968,'blne','#0x3e669c')
    anchor(0x3d796c,'bl','#0x3d5d40')
    anchor(0x3d7970,'bl','#0x41daec')
    anchor(0x3d5d40,'ldrb','r1, [r4, #0x148]')
    anchor(0x3d5d44,'add','r0, sp, #4')
    anchor(0x3d5d48,'mov','pc, lr')
    anchor(0x41daf4,'ldr','r0, [pc, #0xe68]')
    anchor(0x41daf8,'ldr','r5, [r0, r1, lsl #2]')
    anchor(0x41dafc,'ldr','r0, [pc, #0xe68]')
    anchor(0x41db0c,'str','r1, [r0, r5]!')
    anchor(0x41dc94,'str','r1, [r0, #0x1cc]')
    body=im.disasm(0x3e669c,0x3e6a74)
    all_calls=calls(im,0x3e669c,0x3e6a74)
    assert Counter(x['operands'] for x in all_calls)==EXPECTED_CALLS
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
    branches=[]
    for a in range(0x3e669c,0x3e6a74,4):
        ins=next(md.disasm(im.read(a,4),a),None)
        assert ins is not None,hex(a)
        assert ins.id not in (capstone.arm.ARM_INS_BX,capstone.arm.ARM_INS_BLX)
        if ins.id==capstone.arm.ARM_INS_B:
            target=int(ins.op_str.lstrip('#'),0)
            assert 0x3e669c<=target<0x3e6a74 or (a,target)==(0x3e6a70,0x34b2c8)
            branches.append(dict(site=f'0x{a:08x}',target=f'0x{target:08x}'))
    own_stores=[x for x in body if x['mnemonic'].startswith(('str','stm'))]
    assert len(own_stores)==47
    direct_r7=[];direct_sp=[];derived=[]
    for x in own_stores:
        a=int(x['vma'],16);o=x['operands']
        if '[r7,' in o or o.startswith('r7, {') or o.startswith('r7!, {'):
            direct_r7.append(x)
        elif '[sp,' in o:
            direct_sp.append(x)
        else:
            # Every other store has immediately preceding conditional or
            # unconditional ADD of its base from r7.
            base=o.split(',')[0] if x['mnemonic'].startswith('stm') else re.search(r'\[(r0|ip|lr|r3|r4|r2)',o).group(1)
            prev=im.disasm(a-4,a)[0]
            assert prev['mnemonic'].startswith('add'),(x,prev)
            assert prev['operands'].startswith(f'{base}, r7, #'),(x,prev)
            off=int(prev['operands'].split('#',1)[1],0)
            n=o.split('{',1)[1].count(',')+1 if x['mnemonic'].startswith('stm') else 1
            extra=4 if x['mnemonic'].startswith('stmib') else 0
            assert off+extra+n*4<=0x4ac,(x,off,n)
            if x['mnemonic'] in ('stmls','stmeq'):
                assert prev['mnemonic']=='add'+x['mnemonic'][3:],(x,prev)
            derived.append(dict(store=x,base_setup=prev,offset=off,word_count=n))
    assert (len(direct_r7),len(direct_sp),len(derived))==(23,3,21)
    assert all(int(re.search(r'\[sp, #([^\]]+)\]',x['operands']).group(1),0)<0x14
               for x in direct_sp)
    # The only changes to output register r7 are this contiguous writeback
    # chain; its net displacement is 0xdc + 12 + 5*8 - 0x110 == 0.
    r7_writers=writers(im,0x3e669c,0x3e6a74,capstone.arm.ARM_REG_R7)
    assert r7_writers==[0x3e66a4,0x3e67bc,0x3e67c8,0x3e67cc,
                        0x3e67d0,0x3e67d4,0x3e67d8,0x3e67dc,0x3e67e4]
    assert 0xdc+12+5*8-0x110==0
    anchor(0x3e67bc,'str','r4, [r7, #0xdc]!')
    anchor(0x3e67c8,'stmib','r7!, {r0, r4, lr}')
    for a in (0x3e67cc,0x3e67d0,0x3e67d4,0x3e67d8,0x3e67dc):
        anchor(a,'stmib','r7!, {r0, r4}')
    anchor(0x3e67e0,'stmib','r7, {r0, r4}')
    anchor(0x3e67e4,'sub','r7, r7, #0x110')
    # Direct r7 stores before/after the writeback interval use the original
    # output base. During the interval the greatest byte written is +0x118.
    for x in direct_r7:
        a=int(x['vma'],16)
        if 0x3e67bc<=a<=0x3e67e0:continue
        m=re.search(r'\[r7, #([^\]]+)\]',x['operands'])
        assert m,x
        assert int(m.group(1),0)+4<=0x4ac,x
    assert 0x118+4<0x4ac
    # Every nested call is either read/register-only or a bounded copy whose
    # destination is rooted at r7. 18dbb0 writes only through dest r0/local sp.
    helper=im.disasm(0x18dbb0,0x18ddf0)
    helper_stores=[x for x in helper if x['mnemonic'].startswith(('str','stm'))]
    assert len(helper_stores)==19
    assert all('[r0]' in x['operands'] or x['operands'].startswith(('r0!, {','sp!, {'))
               for x in helper_stores)
    assert not writers(im,0x18dbb0,0x18ddf0,capstone.arm.ARM_REG_R7)
    for start,end in PURE_HELPERS:
        rows=im.disasm(start,end)
        assert not calls(im,start,end)
        assert not [x for x in rows if x['mnemonic'].startswith(('str','stm'))]
        assert not writers(im,start,end,capstone.arm.ARM_REG_R7)
    for start,end in COPY_WRAPPERS:
        rows=im.disasm(start,end)
        assert len(calls(im,start,end))==1
        assert calls(im,start,end)[0]['operands']=='#0x18dbb0'
        assert not [x for x in rows if x['mnemonic'].startswith(('str','stm'))]
        assert not writers(im,start,end,capstone.arm.ARM_REG_R7)
    copy_rows=[]
    assert {int(x['vma'],16) for x in all_calls if x['operands'] in
            ('#0x18dbb0','#0x3e6fb0','#0x3e6f88')}==set(COPY_SITES)
    for site,(set_a,set_m,set_o,len_a,len_m,len_o,off,length) in COPY_SITES.items():
        anchor(set_a,set_m,set_o)
        anchor(len_a,len_m,len_o)
        assert off+length<=0x4ac
        copy_rows.append(dict(call=f'0x{site:08x}',destination_offset=off,
                              length=length,end_exclusive=off+length))
    assert 4+0x4ac<0x6a8
    assert im.u32(0x41daf4+8+0xe68)==0x853ca0
    assert im.u32(0x41dafc+8+0xe68)==0x30211d20
    assert im.u32(0x853ca0+4)==0x30000
    indexed_destination=0x30211d20+0x30000+0x1cc
    assert indexed_destination==0x30241eec
    assert indexed_destination!=0xc1403ab0
    prior=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-selected-sixth-249-v1.json'
    evidence=dict(
        scope='3e669c from selected 355f44 input, ordinary nonaliased stack and normal helper returns; all object field values',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        predecessor_249_sha256=sha(prior.read_bytes()),
        anchors=list(anchor_rows.values()),
        own_store_count=len(own_stores),
        own_store_classes=dict(direct_output_r7=len(direct_r7),
                               own_stack_sp=len(direct_sp),
                               derived_from_output_r7=len(derived)),
        derived_stores=derived,
        nested_calls=all_calls,
        branch_targets=branches,
        bounded_copy_calls=copy_rows,
        max_output_end_exclusive=0x4ac,
        selected_index=1,
        selected_41dc94_destination=f'0x{indexed_destination:08x}',
        conclusion='All seven direct pre-read callees preserve the selected initial object+0x148 byte 1 under stated assumptions; 3d7970 passes index 1 and 41dc94 targets 30241eec on the saved table.',
        limits=[
            'This proves store destinations, not the runtime values of object fields or actual boot-to-mode-5 reachability.',
            'Aliased/corrupt stack, modified code, asynchronous writers, and indirect entry into the middle of helpers are outside scope.',
            'The static join depends on predecessor 243-249 proofs and the saved table; runtime mutation of the table is outside scope.',
            'No firmware or camera code was executed.',
        ],
    )
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'own_stores':len(own_stores),
                      'nested_calls':len(all_calls),'object_stores':0}))


if __name__=='__main__':main()
