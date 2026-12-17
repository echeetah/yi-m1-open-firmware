#!/usr/bin/env python3
"""Bound exact stage-adjacent literals and local reset lengths in saved ARM code."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

STAGE = 0xc1433f94
EXPECTED_LITERALS = {
    0x14f0e0: 0xc1433f38,
    0x14f88c: 0xc1433f70,
    0x14fe08: 0xc1433f70,
    0x1502e0: 0xc1433f60,
    0x1502f4: 0xc1433f54,
    0x1502f8: 0xc1433f70,
    0x150830: 0xc1433f70,
}
EXPECTED_REFS = {
    0x14f0e0: [0x14ee68,0x14eee0],
    0x14f88c: [0x14f700,0x14f70c,0x14f958,0x14f9ec],
    0x14fe08: [0x14fb08,0x14fe60,0x150098,0x1500e8,0x150158],
    0x1502e0: [0x150034],
    0x1502f4: [0x1503a4,0x150488,0x150498,0x150878],
    0x1502f8: [0x150284],
    0x150830: [0x1506f4,0x150720,0x150738,0x1507b8,0x1507d8,0x1507f4,0x15080c],
}
ANCHORS = {
    0x1503a4: ('ldr', 'r5, [pc, #-0xb8]'),
    0x1503a8: ('bl', '#0x150888'),
    0x1503ac: ('bl', '#0x18df70'),
    0x150478: ('mov', 'r1, #3'),
    0x15047c: ('bl', '#0x191a4c'),
    0x191a4c: ('cmp', 'r0, #0'),
    0x191a50: ('moveq', 'r0, #1'),
    0x191a54: ('mov', 'pc, lr'),
    0x150488: ('ldreq', 'r5, [pc, #-0x19c]'),
    0x15048c: ('moveq', 'r0, r5'),
    0x150490: ('beq', '#0x150500'),
    0x150498: ('ldr', 'r5, [pc, #-0x1ac]'),
    0x15049c: ('mov', 'r0, r5'),
    0x1504a0: ('bl', '#0x18df70'),
    0x1504fc: ('bl', '#0x150874'),
    0x150500: ('bl', '#0x18df70'),
    0x150874: ('ldr', 'r4, [r5, #4]'),
    0x150878: ('ldr', 'r5, [pc, #-0x58c]'),
    0x15087c: ('mov', 'r0, r5'),
    0x150880: ('mov', 'r1, #3'),
    0x150888: ('mov', 'r0, r5'),
    0x15088c: ('mov', 'r1, #3'),
    0x1508a4: ('bl', '#0x150874'),
    0x1508a8: ('bl', '#0x18df70'),
    0x18df70: ('subs', 'r1, r1, #0xc'),
    0x18df74: ('mov', 'r2, #0'),
    0x18df78: ('blo', '#0x18dfe8'),
    0x18dfe8: ('adds', 'r1, r1, #0xc'),
    0x18dff0: ('str', 'r2, [r0], #4'),
    0x18dff4: ('subs', 'r1, r1, #1'),
    0x150158: ('ldr', 'r4, [pc, #-0x358]'),
    0x150160: ('add', 'r0, r4, #0x20'),
    0x150164: ('stm', 'r0, {r1, r2, r3, ip}'),
    0x1507b8: ('ldreq', 'r1, [pc, #0x70]'),
    0x1507c4: ('moveq', 'r0, #1'),
    0x1507c8: ('streq', 'r0, [r1, #0x24]'),
    0x15080c: ('ldr', 'r1, [pc, #0x1c]'),
    0x150810: ('mov', 'r0, #2'),
    0x150814: ('str', 'r0, [r1, #0x24]'),
    0x14fe60: ('ldr', 'r6, [pc, #-0x60]'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x150058: ('mov', 'r0, #2'),
    0x15005c: ('str', 'r0, [r6, #0x24]'),
}


def refs_for_literal(im, literal):
    text = im.blobs['text']
    lo = max(BASES['text'], literal-0x1008) & ~3
    hi = min(BASES['text']+len(text)-4, literal+0xff8)
    out = []
    for a in range(lo,hi+1,4):
        row = im.disasm(a,a+4)[0]
        if row.get('literal',{}).get('vma') == f'0x{literal:08x}':
            out.append(row)
    return out


def main():
    out=Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im=Image()
    observed=[]
    for name,blob in im.blobs.items():
        for off in range(0,len(blob)-3,4):
            value=struct.unpack_from('<I',blob,off)[0]
            if 0xc1433f38 <= value <= STAGE:
                observed.append((BASES[name]+off,value,name))
    assert {a:v for a,v,_ in observed} == EXPECTED_LITERALS,observed
    assert all(name=='text' for _,_,name in observed)
    refs={}
    for literal,want in EXPECTED_REFS.items():
        rows=refs_for_literal(im,literal)
        assert [int(x['vma'],16) for x in rows]==want,(hex(literal),rows)
        refs[f'0x{literal:08x}']=rows
    anchors=[]
    for a,expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert 0xc1433f54 + 3*4 <= STAGE
    calls=im.branch_candidates([0x14f700])
    assert [x['vma'] for x in calls['0x0014f700']]==[
        '0x001637b8','0x001638dc','0x00163df0','0x00163e68','0x00185f08']
    result={
        'scope':'Aligned literal census for [c1433f38,c1433f94] across trusted sections, exact PC-relative references and three local reset arguments. Not full computed-alias or dynamic-writer census.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'stage':f'0x{STAGE:08x}',
        'aligned_literals':[{'vma':f'0x{a:08x}','value':f'0x{v:08x}','section':n} for a,v,n in observed],
        'literal_references':refs,
        'branch_to_base_return':calls,
        'anchors':anchors,
        'windows':{
            'reset_3ac':im.disasm(0x1503a0,0x1503c0),
            'reset_4a0_500':im.disasm(0x150464,0x1504b0)+im.disasm(0x1504f0,0x150514)+im.disasm(0x191a4c,0x191a58),
            'reset_helpers':im.disasm(0x150874,0x150894)+im.disasm(0x1508a0,0x1508b4)+im.disasm(0x18df70,0x18df8c)+im.disasm(0x18dfe8,0x18e000),
            'local_stage_writers':im.disasm(0x15014c,0x15016c)+im.disasm(0x1507b0,0x1507d0)+im.disasm(0x150808,0x150818)+im.disasm(0x150050,0x150060),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(observed)} literals, {sum(map(len,refs.values()))} references, {len(anchors)} anchors; three local resets bounded')


if __name__=='__main__':
    main()
