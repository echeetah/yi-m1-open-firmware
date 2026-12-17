#!/usr/bin/env python3
"""Read-only address proof for indexed writer of c140e8e6."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3ad5c: ('ldr', 'r2, [r4, #0x10]'),
    0x3ad60: ('bl', '#0x3c478'),
    0x3c478: ('mov', 'r5, lr'),
    0x3c47c: ('bl', '#0x126b24'),
    0x3c480: ('blx', 'r2'),
    0x126b24: ('mov', 'r1, #1'),
    0x126b28: ('mov', 'r0, #0x10'),
    0x3a3e0: ('ldr', 'r4, [pc, #0xa78]'),
    0x3c570: ('mov', 'r6, r1'),
    0x3a570: ('ldr', 'r1, [r4, #0x1c]'),
    0x3a574: ('add', 'r1, r1, r5, lsl #3'),
    0x3a578: ('ldr', 'r1, [r1, #4]'),
    0x3a580: ('movne', 'r0, r6'),
    0x3a584: ('blxne', 'r1'),
    0x3f500: ('ldr', 'r1, [pc, #-0xa68]'),
    0x3f504: ('ldr', 'r2, [pc, #-0xa54]'),
    0x3f508: ('ldrb', 'r1, [r1]'),
    0x3f50c: ('ldr', 'r3, [pc, #0x32c]'),
    0x3f510: ('add', 'ip, r1, r2'),
    0x3f514: ('and', 'r0, r0, #0xff'),
    0x3f518: ('cmp', 'r0, #1'),
    0x3f51c: ('bne', '#0x3f560'),
    0x3f528: ('ldr', 'r3, [pc, #-0xa84]'),
    0x3f52c: ('ldr', 'r0, [r3]'),
    0x3f530: ('strb', 'r0, [ip, #0x30]'),
    0x3f55c: ('b', '#0x3f59c'),
    0x3f59c: ('b', '#0xf880'),
    0xf880: ('mov', 'r0, #0'),
    0xf884: ('bx', 'lr'),
    0x3ad64: ('bl', '#0xcf878'),
    0x3ad68: ('bl', '#0xee058'),
    0x3ad6c: ('ldrb', 'r5, [r0]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image=Image()
    rows=[]
    for pc,expected in ANCHORS.items():
        row=image.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,(pc,row,expected)
        rows.append(row)
    literals={}
    for pc,value in {0x3f500:0xc14c7b20,0x3f504:0xc140e8b4,
                     0x3f528:0xc140e97c}.items():
        actual=image.disasm(pc,pc+4)[0]['literal']['u32']
        assert actual==f'0x{value:08x}',(pc,actual,value)
        literals[f'0x{pc:08x}']=actual
    base=0x52a444
    assert image.u32(base+16*8)==16 and image.u32(base+16*8+4)==0x3f500
    targets={str(index):f'0x{0xc140e8b4+index+0x30:08x}' for index in range(5)}
    assert targets['1']=='0xc140e8e5'
    assert targets['2']=='0xc140e8e6'
    result={
        'scope':'One indexed direct STRB in initialized selector-16 callback; not all writers of c140e8e6',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'anchors':rows,'literals':literals,
        'table_row16':{'vma':f'0x{base+16*8:08x}','bytes_hex':image.read(base+16*8,8).hex()},
        'index_targets':targets,
        'facts':[
            '0x3f500 reads index byte [c14c7b20]; 0x3f510 forms ip=c140e8b4+index.',
            'For input argument 1, 0x3f52c reads [c140e97c] and 0x3f530 writes its low byte at ip+0x30.',
            'With index 2 and [c140e97c] low byte 1, this writes c140e8e6=1.',
            'In the 0x3aca4 witness, selector 16 occurs before the 1->2 increment, so index 1 writes c140e8e5 instead.'
        ],
        'limitations':[
            'No prior selector-16 call with index 2 and word value 1 is proven active at dialog 0x1d00.',
            'This is a positive writer proof, not a full alias/copy/DMA writer census.',
            'Live RAM values and ordering across invocations are unmeasured.',
            'No physical key, GUI event, or pairing result is established.'
        ]
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} A32 anchors; index 1 -> e5, index 2 -> e6')


if __name__=='__main__':
    main()
