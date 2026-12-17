#!/usr/bin/env python3
"""Read-only proof of GUI event code 2 to conditional B=1 writer."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1457f0: ('ldr', 'fp, [sl, #8]'),
    0x1457f8: ('sub', 'r0, fp, #1'),
    0x1457fc: ('cmp', 'r0, #0x3e'),
    0x145800: ('bhs', '#0x145810'),
    0x145804: ('mov', 'r0, sl'),
    0x145808: ('bl', '#0x145320'),
    0x145810: ('ldr', 'r0, [pc, #0x490]'),
    0x145814: ('sub', 'r0, fp, r0'),
    0x145818: ('cmp', 'r0, #0xc'),
    0x14581c: ('bhs', '#0x145cd4'),
    0x145320: ('push', '{r4, r5, r6, r7, lr}'),
    0x145324: ('bl', '#0x172d28'),
    0x172d2c: ('mov', 'r4, r0'),
    0x14532c: ('ldr', 'r0, [pc, #0x930]'),
    0x145330: ('ldr', 'r2, [r4, #8]'),
    0x145334: ('bl', '#0xb3714'),
    0x145338: ('ldr', 'r1, [pc, #0x928]'),
    0x14533c: ('add', 'r0, r0, r1'),
    0x145340: ('mov', 'pc, r0'),
    0xb3718: ('bl', '#0x3b4190'),
    0xb371c: ('bl', '#0x18e764'),
    0x3b4190: ('add', 'r0, r0, #0x18'),
    0x3b4194: ('mov', 'r1, #0xb'),
    0x18e77c: ('ldrb', 'r4, [r0, r3]'),
    0x18e780: ('cmp', 'r2, r4'),
    0x18e78c: ('lsleq', 'r1, r3, #1'),
    0x18e790: ('addeq', 'r1, r1, #4'),
    0x18e794: ('subeq', 'r0, r0, r1'),
    0x18e798: ('ldrheq', 'r0, [r0]'),
    0x145368: ('mov', 'r0, r4'),
    0x14536c: ('bl', '#0x143690'),
    0x143690: ('str', 'lr, [sp, #-4]!'),
    0x143694: ('ldr', 'r1, [pc, #-0x1ec]'),
    0x1436a0: ('ldr', 'r2, [r1, #8]'),
    0x1436a4: ('cmp', 'r2, #4'),
    0x1436a8: ('bne', '#0x1436c8'),
    0x1436c8: ('ldrsb', 'r0, [r1, #0x3d]'),
    0x1436cc: ('cmp', 'r0, #0'),
    0x1436d0: ('beq', '#0x143700'),
    0x1436d4: ('ldr', 'r0, [r1, #0x40]'),
    0x1436d8: ('cmp', 'r0, #0x1a00'),
    0x1436dc: ('popne', '{pc}'),
    0x1436e0: ('cmp', 'r2, #2'),
    0x1436e8: ('blne', '#0x59edc'),
    0x1436ec: ('mov', 'r0, #0'),
    0x1436f0: ('bl', '#0x7da08'),
    0x1436f4: ('bl', '#0x1491a0'),
    0x1436f8: ('bl', '#0x14bab0'),
    0x14bab4: ('ldr', 'ip, [pc, #0x6b8]'),
    0x14bad4: ('bl', '#0x1863e8'),
    0x14bad8: ('popeq', '{r0, r1, r2, r3, r4, pc}'),
    0x14badc: ('mov', 'r0, #1'),
    0x14bae0: ('str', 'r0, [ip]'),
    0x1863e8: ('ldr', 'r0, [ip]'),
    0x1863ec: ('cmp', 'r0, #1'),
}


def main():
    output=Path(sys.argv[1])
    if output.exists(): raise SystemExit('refusing to replace evidence')
    image=Image()
    anchors=[]
    for address,expected in ANCHORS.items():
        row=image.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    literals={0x145810:0x400d0,0x14532c:0x61b970,0x145338:0x145344,
              0x143694:0xc1431ff8,0x14bab4:0xc1514a14}
    for address,value in literals.items():
        assert int(image.disasm(address,address+4)[0]['literal']['u32'],16)==value
    raw=image.read(0x61b970,0x23)
    keys=list(raw[0x18:0x23])
    assert keys==[1,2,3,4,7,8,9,0x12,0x39,0x3a,0x3c]
    rows=[]
    for index,key in enumerate(keys):
        offset=struct.unpack_from('<H',raw,0x14-2*index)[0]
        rows.append({'event_code':key,'table_index':index,
                     'halfword_offset':f'0x{offset:04x}',
                     'case_pc':f'0x{0x145344+offset:08x}'})
    assert rows[1]['case_pc']=='0x00145368'
    default_offset=struct.unpack_from('<H',raw,0x16)[0]
    assert default_offset==0x1f0 and 0x145344+default_offset==0x145534
    result={
        'scope':'Small GUI event code 2 to conditional B=1 through one decoded table. Physical button mapping, HTTP/BLE producer, runtime GUI state, indirect calls and actual B value are excluded.',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'anchors':anchors,
        'literals':{f'0x{k:08x}':f'0x{v:08x}' for k,v in literals.items()},
        'dispatch_table':image.span(0x61b970,0x23),
        'entries':rows,
        'default_offset':f'0x{default_offset:04x}',
        'conditional_B_writer':{
            'event_code':2,'branch_to':'0x00143690','object_base':'0xc1431ff8',
            'required_fields':{'plus_8':'not 4; witness 2 skips 0x59edc','plus_0x3d':'nonzero','plus_0x40':'0x1a00'},
            'writer':'0x0014bae0','B_address':'0xc1514a14','value':1},
        'windows':{
            'event_range':image.disasm(0x1457e8,0x145820),
            'switch':image.disasm(0x145320,0x145374),
            'lookup':image.disasm(0xb3714,0xb3724)+image.disasm(0x3b4190,0x3b419c)+image.disasm(0x18e764,0x18e7b4),
            'B_conditions':image.disasm(0x143690,0x143700),
            'B_writer':image.disasm(0x14bab0,0x14bae4),
            'B_compare_helper':image.disasm(0x1863e8,0x1863f4),
        },
    }
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; 11 keys; GUI event+8=2 selects conditional B=1 path')


if __name__=='__main__':main()
