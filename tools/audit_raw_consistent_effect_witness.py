#!/usr/bin/env python3
"""Read-only cross-check of a conditional single-state raw effect witness."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3ad10: ('ldr', 'r2, [r4, #0x24]'),
    0x3ad14: ('cmp', 'r2, #0'),
    0x3ad18: ('beq', '#0x3adc0'),
    0x3ad1c: ('ldr', 'r3, [pc, #0x150]'),
    0x3ad20: ('bl', '#0x5cfc8'),
    0x3ad24: ('bne', '#0x3adc0'),
    0x5cfc8: ('ldrb', 'r2, [r3]'),
    0x5cfcc: ('cmp', 'r2, #1'),
    0x3ad54: ('bl', '#0x191a4c'),
    0x3ad58: ('popeq', '{r4, r5, r6, pc}'),
    0x3ad60: ('bl', '#0x3c478'),
    0x3ad64: ('bl', '#0xcf878'),
    0x3ad68: ('bl', '#0xee058'),
    0xcf878: ('ldr', 'r0, [pc, #-0x120]'),
    0xcf87c: ('ldrb', 'r1, [r0]'),
    0xee058: ('add', 'r1, r1, #1'),
    0xee05c: ('strb', 'r1, [r0]'),
    0x3ad6c: ('ldrb', 'r5, [r0]'),
    0x3ad70: ('ldr', 'r0, [pc, #0x100]'),
    0x3ad74: ('ldrsb', 'r5, [r0, r5]'),
    0x3ad78: ('mov', 'r0, #5'),
    0x3ad7c: ('mov', 'r1, r5'),
    0x3ad80: ('bl', '#0x18e8f0'),
    0x18e900: ('movs', 'r2, r0'),
    0x18e914: ('cmp', 'r2, r1, lsr #1'),
    0x18e918: ('bhi', '#0x18e9a4'),
    0x18e9a4: ('cmp', 'r1, r2'),
    0x18e9a8: ('adc', 'r3, r3, r3'),
    0x18e9b8: ('mov', 'r0, r3'),
    0x18e9c8: ('bx', 'lr'),
    0x3ad84: ('ldr', 'r2, [pc, #0xdc]'),
    0x3ad88: ('bl', '#0x3708cc'),
    0x3708cc: ('ldr', 'r1, [r2]'),
    0x3708d0: ('cmp', 'r0, r1'),
    0x3ad8c: ('bne', '#0x3ada4'),
    0x3ad90: ('str', 'r5, [r2]'),
    0x3ad98: ('mov', 'r0, #0x19'),
    0x3ad9c: ('blx', 'r2'),
    0x3adb4: ('mov', 'r0, #8'),
    0x3adb8: ('blx', 'r2'),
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
    for pc,value in {0x3ad1c:0xc14c7b20,0xcf878:0xc14c7b20,
                     0x3ad70:0xc140e8e4,0x3ad84:0xc140e97c}.items():
        actual=image.disasm(pc,pc+4)[0]['literal']['u32']
        assert actual==f'0x{value:08x}',(pc,actual,value)
        literals[f'0x{pc:08x}']=actual
    division_window=image.disasm(0x18e8f0,0x18e9cc)
    assert all(not x['mnemonic'].startswith(('str','stm','swp'))
               and x['mnemonic'] not in ('bl','blx') for x in division_window)
    assert 1 // 5 == 0
    base=0x52a444
    for index,callback in ((8,0x3f2b8),(16,0x3f500),(25,0x3f990)):
        assert image.u32(base+index*8)==index
        assert image.u32(base+index*8+4)==callback
    assert image.u32(0xc09b25b4)==0xc150b533
    assert image.u32(0xc09b25c0)==1
    result={
        'scope':'Conditional local state witness from raw aux24 branch to selector-8 late action gate, not runtime reachability',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'anchors':rows,'literals':literals,'division_window':division_window,
        'saved_object':{'index_pointer':'0xc150b533','count':1},
        'state_requirements':[
            '[c1414ce4+0x24] != 0 and [c14c7b20] == 1 at 0x3ad20.',
            'The branch at 0x3ad58 continues; initialized selector 16 returns normally without altering c14c7b20.',
            '[c140e8e6] == 1 after c14c7b20 increments to 2; the signed lookup gives r5=1.',
            '[c140e97c] == 0 at 0x3ad88; divisor 5 and dividend 1 give quotient 0, so 0x3ad90 stores 1.',
            '[c140e980] == c09b25a8 and [c150b534] != 1 so selector 25 preserves c140e97c=1.',
            'Later selector 8 still needs pointer/byte/predicate guards and normal nested returns.'
        ],
        'limitations':[
            'The listed RAM states are a logical witness, not observed or proved reachable together on a camera.',
            'The arithmetic identity is independently checked for 1/5; the A32 helper body is retained for review, not executed.',
            'The prior source of c140e8e6=1, all earlier branches, and concurrent alias writers remain unproven.',
            'No raw-button to GUI-event bridge or pairing result is established.'
        ]
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} A32 anchors; conditional 1/5 -> 0 -> c140e97c=1 witness')


if __name__=='__main__':
    main()
