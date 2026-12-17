#!/usr/bin/env python3
"""Bounded read-only fact check of the USB mode-5 selector RAM word."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha

TARGET = 0xc09b5214
ANCHORS = {
    0xc191c: ('ldr', 'r2, [pc, #0x338]'),
    0xc1920: ('cmp', 'r0, #1'),
    0xc1924: ('bne', '#0xc1934'),
    0xc1928: ('ldr', 'r0, [r2]'),
    0xc192c: ('cmp', 'r0, r1'),
    0xc1930: ('strne', 'r1, [r2]'),
    0xc1934: ('b', '#0x18b78'),
    0xc1950: ('ldr', 'r4, [pc, #0x304]'),
    0xc1954: ('ldr', 'r0, [r4]'),
    0xc1970: ('ldr', 'r1, [r4]'),
    0xc1984: ('beq', '#0xc19d4'),
    0xc1998: ('movne', 'r0, #5'),
    0xc199c: ('strne', 'r0, [r4]'),
    0xc19d4: ('mov', 'r5, #5'),
    0xc19d8: ('str', 'r5, [r4]'),
    0xc19ec: ('strb', 'r0, [r1, #0xc]'),
    0xc19f8: ('mov', 'r0, r5'),
    0xc19fc: ('bl', '#0xb4cf0'),
    0xc1a60: ('ldr', 'r1, [pc, #0x1f4]'),
    0xc1a64: ('bl', '#0x33f6c'),
    0xc1a68: ('strne', 'r4, [r1]'),
    0x33f6c: ('ldr', 'r0, [r1]'),
    0x33f70: ('cmp', 'r0, #0'),
    0xb1c64: ('bl', '#0x355a5c'),
    0xb1c68: ('bl', '#0xc191c'),
    0x355a5c: ('mov', 'r1, #5'),
    0x355a60: ('mov', 'r0, #1'),
    0xb4c50: ('bl', '#0x355660'),
    0xb4c54: ('bl', '#0xc191c'),
    0x355660: ('mov', 'r1, #7'),
    0x355664: ('mov', 'r0, #0'),
    0xb4c6c: ('mov', 'r0, #0'),
    0xb4c70: ('bl', '#0xc191c'),
    0xb4c4c: ('blne', '#0xc1a14'),
    0xc1a14: ('push', '{r0, r4, lr}'),
    0xc1a28: ('bl', '#0xb3f04'),
    0xc1a2c: ('cmp', 'r0, #2'),
    0xc1a30: ('popne', '{r0, r4, pc}'),
    0xb3f04: ('ldr', 'r2, [pc, #0x7c]'),
    0xb3f08: ('b', '#0x18b70'),
    0xb4a14: ('mla', 'r4, r2, r0, r1'),
    0xb4db0: ('mov', 'r4, lr'),
    0xb4dbc: ('ldrsh', 'r1, [sp]'),
    0xb4dc0: ('ldr', 'r0, [sp, #4]'),
    0xb4dc4: ('mov', 'r2, #0x3e8'),
    0xef298: ('ldr', 'r1, [pc, #0x1ec]'),
    0xef29c: ('ldr', 'r2, [r1, #4]'),
    0xef2a0: ('ldrsh', 'r1, [r1]'),
    0xef2a4: ('str', 'r2, [r0, #4]'),
    0xef2a8: ('strh', 'r1, [r0]'),
    0xef2c8: ('cmp', 'r0, #0x3e8'),
    0xef2d4: ('strge', 'r0, [r1, #4]'),
    0xef2dc: ('strhge', 'r0, [r1]'),
    0x26320: ('bl', '#0xb4a0c'),
    0xc1958: ('cmp', 'r0, #5'),
    0xc1978: ('moveq', 'r1, #0'),
    0xc19b8: ('strb', 'r4, [r0, #0xc]'),
    0x30480c: ('ldrb', 'r2, [r7, #1]'),
    0x304814: ('subs', 'r2, r2, #0x64'),
    0x30481c: ('beq', '#0x30483c'),
    0x304820: ('subs', 'r2, r2, #2'),
    0x304824: ('blo', '#0x304850'),
    0x304828: ('beq', '#0x304898'),
    0x304830: ('beq', '#0x3048c8'),
    0x3048f0: ('mov', 'r6, #0xc'),
    0x3048f4: ('strb', 'r6, [r4]'),
}


def literal_xrefs(im, literal_address):
    blob = im.blobs['text']
    base = BASES['text']
    rows = []
    for off in range(0, len(blob)-3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        # A32 immediate load with PC base, no byte transfer.
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base + off
        disp = word & 0xfff
        effective = pc + 8 + (disp if word & (1 << 23) else -disp)
        if effective == literal_address:
            rows.append(im.disasm(pc, pc+4)[0])
    return rows


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    assert im.u32(TARGET) == 5
    assert im.u32(0xc09b4bbc) == 6
    assert int(im.disasm(0xb3f04,0xb3f08)[0]['literal']['u32'],16) == 0xc09b4bbc
    assert im.u32(0xc1c5c) == TARGET
    assert int(im.disasm(0xef298,0xef29c)[0]['literal']['u32'],16) == 0xc1513154
    exact = {}
    for name, blob in im.blobs.items():
        needle = struct.pack('<I', TARGET)
        exact[name] = [f'0x{BASES[name]+off:08x}' for off in range(0,len(blob)-3,4)
                       if blob[off:off+4] == needle]
    assert exact == {'text':['0x000c1c5c'],'rodata':[],'data':[]}
    xrefs = literal_xrefs(im, 0xc1c5c)
    assert [r['vma'] for r in xrefs] == ['0x000c191c','0x000c1950','0x000c1a60']
    callers = im.branch_candidates([0xc191c,0xc1a14,0xb4a0c])
    assert [x['vma'] for x in callers['0x000c191c']] == [
        '0x000b1c68','0x000b4c54','0x000b4c70']
    assert [x['vma'] for x in callers['0x000c1a14']] == ['0x000b4c4c']
    assert [x['vma'] for x in callers['0x000b4a0c']] == ['0x00026320']
    result = {
        'scope':'directive sections 12-13: one literal is referenced by three instructions and reaches two distinct direct store sites',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'target_initial_span':im.span(TARGET,4),
        'preceding_gate_initial_span':im.span(0xc09b4bbc,4),
        'literal_span':im.span(0xc1c5c,4),
        'aligned_exact_words':exact,
        'pc_relative_literal_xrefs':xrefs,
        'direct_callers':callers,
        'anchors':rows,
        'confirmed_direct_writers':[
            {'pc':'0x000c1930','value':'r1, only when r0==1 and old word !=r1'},
            {'pc':'0x000c199c','value':'constant 5 on the selected branch'},
            {'pc':'0x000c19d8','value':'constant 5 on selector value 2 branch, after reading that value'},
            {'pc':'0x000c1a68','value':'runtime r4 from caller, only if [c09b5214]!=0 and preceding branches pass'},
        ],
        'confirmed_c191c_direct_caller_values':{
            '0x000b1c68':'r0=1,r1=5 from 0x355a5c',
            '0x000b4c54':'r0=0,r1=7 from 0x355660; write branch not entered',
            '0x000b4c70':'r0=0,r1=7; write branch not entered',
        },
        'runtime_r4_origin':'0xb4a14 computes 1000*seconds+milliseconds from c1513154 fields copied by 0xef298; equality to 2 requires a very specific runtime timer state and all preceding gates',
        'unresolved':'0xc1a68 may write 2 if runtime r4==2, prior [c09b4bbc]==2 and remaining guards pass; neither this combined state nor a touchless entry is established by these anchors',
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'anchors':len(rows),
                      'xrefs':[x['vma'] for x in xrefs],
                      'direct_writers':[x['pc'] for x in result['confirmed_direct_writers']]},ensure_ascii=False))


if __name__=='__main__':
    main()
