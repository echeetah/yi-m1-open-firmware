#!/usr/bin/env python3
"""Read-only proof of two increment-before-selector-16 routes."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3a500: ('push', '{r4, r5, r6, lr}'),
    0x3a504: ('bl', '#0x3a3e0'),
    0x3a508: ('bl', '#0x3c570'),
    0x3a570: ('ldr', 'r1, [r4, #0x1c]'),
    0x3a578: ('ldr', 'r1, [r1, #4]'),
    0x3a580: ('movne', 'r0, r6'),
    0x3a584: ('blxne', 'r1'),
    0x3a73c: ('push', '{r1, r2, r4, r5, r6, r7, sl, lr}'),
    0x3a740: ('ldr', 'r6, [pc, #0x718]'),
    0x3a7ac: ('lsl', 'r5, r5, #0x10'),
    0x3a7b4: ('lsr', 'r5, r5, #0x10'),
    0x3a7b8: ('subs', 'r0, r5, r1'),
    0x3a7c0: ('bhi', '#0x3a9e0'),
    0x3a7cc: ('add', 'pc, pc, r1, lsl #2'),
    0x3a8cc: ('ldr', 'r0, [sl]'),
    0x3a8e0: ('ldrb', 'r0, [r0, r7]'),
    0x3a8e4: ('ands', 'r0, r0, #1'),
    0x3a8e8: ('bne', '#0x3a9e0'),
    0x3a904: ('ldr', 'r4, [r7]'),
    0x3a90c: ('ands', 'r4, r4, #0xf0000000'),
    0x3a910: ('beq', '#0x3a9e0'),
    0x3a928: ('bl', '#0x16618'),
    0x3a92c: ('cmp', 'r4, #0xf0000000'),
    0x3a930: ('bne', '#0x3a98c'),
    0x3a934: ('ldr', 'r2, [r6, #0x10]'),
    0x3a938: ('bl', '#0x126b24'),
    0x3a93c: ('blx', 'r2'),
    0x3a940: ('bl', '#0xcf878'),
    0x3a944: ('ldr', 'r2, [r6, #0x10]'),
    0x3a948: ('bl', '#0xee058'),
    0x3a94c: ('bl', '#0x126b24'),
    0x3a950: ('blx', 'r2'),
    0x3a98c: ('cmp', 'r4, #0x10000000'),
    0x3a990: ('bne', '#0x3a9cc'),
    0x3a994: ('mov', 'r0, r7'),
    0x3a998: ('bl', '#0x3a670'),
    0x3a99c: ('ldr', 'r2, [r6, #0x10]'),
    0x3a9a0: ('bl', '#0x3c478'),
    0x3a9b4: ('mov', 'r0, r7'),
    0x3a9b8: ('bl', '#0x3a670'),
    0x3a9bc: ('bl', '#0xcf878'),
    0x3a9c0: ('ldr', 'r2, [r6, #0x10]'),
    0x3a9c4: ('bl', '#0xee058'),
    0x3a9c8: ('bl', '#0x3c478'),
    0x3a9d8: ('bl', '#0xcf878'),
    0x3a9dc: ('bl', '#0xee058'),
    0xcf878: ('ldr', 'r0, [pc, #-0x120]'),
    0xcf87c: ('ldrb', 'r1, [r0]'),
    0xee058: ('add', 'r1, r1, #1'),
    0xee05c: ('strb', 'r1, [r0]'),
    0x126b24: ('mov', 'r1, #1'),
    0x126b28: ('mov', 'r0, #0x10'),
    0x3c570: ('mov', 'r6, r1'),
    0x3c47c: ('bl', '#0x126b24'),
    0x3c480: ('blx', 'r2'),
    0x3f500: ('ldr', 'r1, [pc, #-0xa68]'),
    0x3f504: ('ldr', 'r2, [pc, #-0xa54]'),
    0x3f508: ('ldrb', 'r1, [r1]'),
    0x3f510: ('add', 'ip, r1, r2'),
    0x3f518: ('cmp', 'r0, #1'),
    0x3f51c: ('bne', '#0x3f560'),
    0x3f528: ('ldr', 'r3, [pc, #-0xa84]'),
    0x3f52c: ('ldr', 'r0, [r3]'),
    0x3f530: ('strb', 'r0, [ip, #0x30]'),
    0x3ad20: ('bl', '#0x5cfc8'),
    0x3ad24: ('bne', '#0x3adc0'),
    0x3ad68: ('bl', '#0xee058'),
    0x3ad74: ('ldrsb', 'r5, [r0, r5]'),
    0x3ad80: ('bl', '#0x18e8f0'),
    0x3ad88: ('bl', '#0x3708cc'),
    0x3ad8c: ('bne', '#0x3ada4'),
    0x3ad90: ('str', 'r5, [r2]'),
    0x3ada4: ('bl', '#0x3abb0'),
    0x3ada8: ('bl', '#0x3a3c8'),
    0x3a3cc: ('str', 'r0, [r1]'),
    0x3708cc: ('ldr', 'r1, [r2]'),
    0x3708d0: ('cmp', 'r0, r1'),
    0x3abb4: ('ldr', 'r0, [r3]'),
    0x3abc4: ('add', 'r0, r0, r0, lsl #2'),
    0x3abec: ('add', 'r3, r0, #5'),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image=Image()
    rows=[]
    for pc,expected in ANCHORS.items():
        row=image.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,(pc,row,expected)
        rows.append(row)
    literals={}
    for pc,value in {0x3a740:0xc1414ce4,0x3a7b0:0xcb45,
                     0xcf878:0xc14c7b20,
                     0x3f500:0xc14c7b20,0x3f504:0xc140e8b4,
                     0x3f528:0xc140e97c}.items():
        actual=image.disasm(pc,pc+4)[0]['literal']['u32']
        assert actual==f'0x{value:08x}',(pc,actual,value)
        literals[f'0x{pc:08x}']=actual
    calls=image.branch_candidates({0x3c478,0x126b24})
    assert len(calls['0x0003c478'])==5
    assert any(x['vma']=='0x0003a9c8' for x in calls['0x0003c478'])
    assert any(x['vma']=='0x0003a94c' for x in calls['0x00126b24'])
    base=0x52a444
    assert image.u32(base+16*8)==16 and image.u32(base+16*8+4)==0x3f500
    jump=list(image.read(0x3a7d0,5))
    assert jump==[1,20,49,36,62]
    assert 0x3a7d4+jump[4]*4==0x3a8cc
    assert 0xc140e8b4+2+0x30==0xc140e8e6
    result={
        'scope':'Two local increment-before-selector-16 routes in 0x3a73c, conditional on branch guards and preserved runtime table',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'anchors':rows,'literals':literals,'jump_table_bytes':jump,
        'jump_case_4_input_low16':'0xcb49',
        'direct_call_candidates':calls,
        'routes':[
            {'increment_pc':'0x0003a948','selector16_pc':'0x0003a94c/0x0003a950',
             'guard':'r4==0xf0000000 at 0x3a92c and earlier guards'},
            {'increment_pc':'0x0003a9c4','selector16_pc':'0x0003a9c8 via 0x3c478',
             'guard':'r4==0x10000000 at 0x3a98c and earlier guards'}
        ],
        'conditional_effect':'If old c14c7b20=1, increment writes 2 before selector16; if [c140e97c] low byte=1 and callback pointer/table unchanged, 0x3f530 writes c140e8e6=1.',
        'handoff_conflict':'The candidate producer has index=2 at the write point and can increment again at 0x3a9d8/0x3a9dc; 0x3aca4 requires index=1 at its early guard. If c140e97c remains word 1, its quotient 1/5=0 takes 0x3ad8c BNE rather than prior witness EQ/store; 0x3abb0 then computes a value from 5 upward before 0x3a3c8 stores it. Both index reset and word reset/preservation must be demonstrated to join the witnesses.',
        'limitations':[
            'Both routes require case4, input low16=0xcb49, and its earlier guards before the high-nibble branch.',
            'The two branch guards, prior byte/word values, runtime callback table and normal returns are unmeasured.',
            '0x3a670 and other nested callees can have side effects; the auditor does not prove stable RAM across them.',
            'Direct branch-candidate census is syntax-only and does not prove these paths execute.',
            'A later use of c140e8e6 during dialog 0x1d00 and raw-to-GUI bridge remain unproven.'
        ]
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} A32 anchors; two increment-before-selector16 routes')


if __name__=='__main__':
    main()
