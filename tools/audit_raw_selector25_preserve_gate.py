#!/usr/bin/env python3
"""Read-only witness for selector 25 preserving c140e97c before selector 8."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3ad84: ('ldr', 'r2, [pc, #0xdc]'),
    0x3ad88: ('bl', '#0x3708cc'),
    0x3708cc: ('ldr', 'r1, [r2]'),
    0x3708d0: ('cmp', 'r0, r1'),
    0x3ad8c: ('bne', '#0x3ada4'),
    0x3ad90: ('str', 'r5, [r2]'),
    0x3ad94: ('bl', '#0x7cf30'),
    0x7cf30: ('ldr', 'r2, [r4, #0x10]'),
    0x7cf34: ('mov', 'r1, #1'),
    0x3ad98: ('mov', 'r0, #0x19'),
    0x3ad9c: ('blx', 'r2'),
    0x3ada0: ('b', '#0x3adac'),
    0x3adac: ('ldr', 'r2, [r4, #0x10]'),
    0x3adb0: ('mov', 'r1, #2'),
    0x3adb4: ('mov', 'r0, #8'),
    0x3adb8: ('blx', 'r2'),
    0x3f990: ('str', 'lr, [sp, #-4]!'),
    0x3f994: ('and', 'r0, r0, #0xff'),
    0x3f998: ('bl', '#0x3f8ec'),
    0x3f99c: ('b', '#0xdb84'),
    0xdb84: ('mov', 'r0, #0'),
    0xdb88: ('pop', '{pc}'),
    0x3f8f0: ('ldr', 'r4, [pc, #-0xb8]'),
    0x3f8f4: ('bl', '#0xfa84'),
    0x3f8f8: ('popeq', '{r4, r5, r6, pc}'),
    0xfa84: ('str', 'lr, [sp, #-4]!'),
    0xfa88: ('mov', 'r5, r0'),
    0xfa8c: ('bl', '#0x14dea4'),
    0x14dea4: ('ldr', 'r0, [r4]'),
    0x14dea8: ('cmp', 'r0, #0'),
    0x3f8fc: ('bl', '#0x3b498'),
    0x3b498: ('ldr', 'r3, [pc, #-0x630]'),
    0x3b49c: ('ldr', 'r1, [r3, #0x40]'),
    0x3b4a4: ('cmp', 'r1, r2'),
    0x3b4ac: ('bxne', 'lr'),
    0x3b4bc: ('b', '#0x37d30'),
    0x37d30: ('cmp', 'r0, r1'),
    0x37d34: ('b', '#0xf1fc'),
    0xf1fc: ('moveq', 'r0, #1'),
    0xf200: ('movne', 'r0, #0'),
    0xf204: ('bx', 'lr'),
    0x3f900: ('cmp', 'r0, #0'),
    0x3f904: ('beq', '#0x3f914'),
    0x3f908: ('ldr', 'r1, [pc, #0xaf0]'),
    0x3f90c: ('bl', '#0xef4e0'),
    0xef4e0: ('ldrb', 'r0, [r1]'),
    0xef4e4: ('cmp', 'r0, #1'),
    0x3f910: ('popls', '{r4, r5, r6, pc}'),
    0x3f914: ('mov', 'r2, #0'),
    0x3f918: ('b', '#0x3f964'),
    0x3f91c: ('ldr', 'r0, [ip]'),
    0x3f920: ('ldr', 'r6, [r1, #0xc]'),
    0x3f924: ('ldrb', 'r6, [r6, r0]'),
    0x3f928: ('cmp', 'r6, #1'),
    0x3f934: ('bne', '#0x3f980'),
    0x3f95c: ('str', 'r0, [ip]'),
    0x3f964: ('ldr', 'r1, [r4]'),
    0x3f968: ('ldr', 'r3, [r1, #0x18]'),
    0x3f96c: ('ldr', 'ip, [pc, #0xa90]'),
    0x3f970: ('cmp', 'r2, r3'),
    0x3f974: ('blt', '#0x3f91c'),
    0x3f978: ('mov', 'r0, #0'),
    0x3f97c: ('str', 'r0, [ip]'),
    0x3f980: ('ldr', 'r2, [r1, #8]'),
    0x3f984: ('add', 'r0, r0, r2'),
    0x3f988: ('str', 'r0, [r1, #0x10]'),
    0x3f98c: ('pop', '{r4, r5, r6, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc+4)[0]
        assert (row['mnemonic'],row['operands']) == expected, (pc,row,expected)
        rows.append(row)
    literals = {}
    for pc,value in {0x3ad84:0xc140e97c,0x3f8f0:0xc140e980,
                     0x3f908:0xc14c7b20,0x3f96c:0xc140e97c}.items():
        actual=image.disasm(pc,pc+4)[0]['literal']['u32']
        assert actual==f'0x{value:08x}',(pc,actual,value)
        literals[f'0x{pc:08x}']=actual
    base=0x52a444
    assert image.u32(base+25*8)==25 and image.u32(base+25*8+4)==0x3f990
    assert image.u32(base+8*8)==8 and image.u32(base+8*8+4)==0x3f2b8
    assert image.u32(0xc09b25b4)==0xc150b533
    assert image.u32(0xc09b25c0)==1
    predicate_window=image.disasm(0x3b498,0x3b4c0)
    assert all(not x['mnemonic'].startswith(('str','stm','swp')) for x in predicate_window)
    result={
        'scope':'Conditional sequential witness only: selector 25 can bypass c140e97c reset before selector 8',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'anchors':rows,'literals':literals,
        'predicate_window':predicate_window,
        'table_rows':{'25':image.read(base+25*8,8).hex(),'8':image.read(base+8*8,8).hex()},
        'saved_object':{'object_vma':'0xc09b25a8','index_byte_pointer_vma':'0xc09b25b4',
                        'index_byte_pointer':'0xc150b533','count_vma':'0xc09b25c0','count':1},
        'witness':[
            'Prior state [c140e980]=c09b25a8, [c140e97c]=1, [c14c7b20]=2; selector 25 argument 1.',
            'At 0x3f8f8 pointer nonzero, so no early return; if 0x3b498 yields zero, 0x3f914 follows; if nonzero, byte 2 makes 0x3f910 POPLS false.',
            'With saved count 1, index 0 enters 0x3f91c; index byte [c150b534] !=1 takes 0x3f934 -> 0x3f980 before 0x3f97c zero-store.',
            'On this local route selector 25 does not directly change [c140e97c], allowing 1 to reach selector 8 if other state and helpers remain stable.'
        ],
        'limitations':[
            'The indexed BSS byte c150b534 and all runtime words are unmeasured.',
            'The local 0x3b498 -> 0x37d30 -> 0xf1fc predicate is read-only, but prior producer of value 1 and concurrent writers are not fully proven.',
            'The alternative slot-byte==1 route can update [c140e97c] and the completed loop writes zero at 0x3f97c.',
            'No GUI producer, physical button, or pairing result is established.'
        ]
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} A32 anchors; selector 25 skip-reset witness')


if __name__=='__main__':
    main()
