#!/usr/bin/env python3
"""Bounded local source-byte trace for dynamic wrapper caller 0xa7468."""
import json
import re
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0xa7324:('add','r0, sp, #0x3c'),
    0xa7328:('bl','#0x150b5c'),
    0xa7360:('add','r0, sp, #0x3c'),
    0xa7364:('bl','#0x150b5c'),
    0xa7368:('ldr','r0, [pc, #0x25c]'),
    0xa736c:('str','r0, [sp, #0x3c]'),
    0xa7370:('add','r0, sp, #0x3c'),
    0xa7374:('bl','#0x109e5c'),
    0xa7378:('ldrb','r0, [sp, #0x41]'),
    0xa7388:('ldrb','r0, [sp, #0x40]'),
    0xa738c:('bl','#0xab8a8'),
    0xa7390:('strb','r0, [sp, #0x40]'),
    0xa7394:('add','r0, sp, #0x3c'),
    0xa7398:('bl','#0xa37ac'),
    0xa739c:('mov','r1, #0x40'),
    0xa73a0:('mov','ip, #0x41'),
    0xa73a4:('bl','#0xab7c4'),
    0xa73a8:('b','#0xa7360'),
    0xa73ac:('mov','r0, sp'),
    0xa73b0:('bl','#0xa2234'),
    0xa73c0:('mov','r0, #0xc0'),
    0xa73c4:('bl','#0xa3178'),
    0xa73e0:('add','r0, sp, #0x20'),
    0xa73e4:('bl','#0xa37ac'),
    0xa73f0:('bl','#0xab7c4'),
    0xa7438:('ldrb','r1, [sp, #0x40]'),
    0xa743c:('ldrb','r0, [sp, #0x41]'),
    0xa7444:('orr','r4, r1, r0, lsl #8'),
    0xa7454:('ldr','r0, [pc, #0x180]'),
    0xa7458:('str','r0, [sp, #4]'),
    0xa745c:('strb','r4, [sp, #8]'),
    0xa7460:('bl','#0xab5bc'),
    0xa7464:('bl','#0xab6f4'),
    0xa7468:('bl','#0x109e5c'),
    0x150b60:('mov','r1, #7'),
    0x150b64:('bl','#0x18df70'),
    0x18df74:('mov','r2, #0'),
    0x18dfe8:('adds','r1, r1, #0xc'),
    0x18dff0:('str','r2, [r0], #4'),
    0x18dff4:('subs','r1, r1, #1'),
    0xab8a8:('mov','r1, r4'),
    0xab8ac:('and','r0, r0, #0x80'),
    0xab5c4:('lsr','r0, r4, #8'),
    0xab6f4:('strb','r0, [sp, #9]'),
    0x75708:('mov','r6, r0'),
    0xa2398:('str','r0, [r6]'),
    0xa23a8:('streq','r0, [r6]'),
    0xa23c4:('streq','r0, [r6]'),
}


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    anchors=[]
    for address,expected in ANCHORS.items():
        row=image.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert image.disasm(0xa7368,0xa736c)[0]['literal']['u32']=='0x08030002'
    assert image.disasm(0xa7454,0xa7458)[0]['literal']['u32']=='0x000a0002'
    outer=image.disasm(0xa7318,0xa746c)
    direct_sp_stores=[]
    for row in outer:
        if not row['mnemonic'].startswith('str'):continue
        m=re.search(r'\[sp(?:, #(0x[0-9a-f]+|[0-9]+))?\]',row['operands'])
        if not m:continue
        offset=int(m.group(1),0) if m.group(1) else 0
        width=1 if row['mnemonic'].startswith('strb') else 2 if row['mnemonic'].startswith('strh') else 4
        direct_sp_stores.append({'vma':row['vma'],'offset':offset,'width':width,'instruction':row})
    assert not [r for r in direct_sp_stores if r['offset']<=0x41<r['offset']+r['width']]
    helper=image.disasm(0xa37ac,0xa3910)
    assert not [r for r in helper if r['mnemonic'].startswith('str') and '[r5' in r['operands']]
    alternate_callee=image.disasm(0xa2234,0xa23c8)
    direct_r6_stores=[r for r in alternate_callee if r['mnemonic'].startswith('str') and '[r6' in r['operands']]
    assert [int(r['vma'],16) for r in direct_r6_stores]==[0xa2398,0xa23a8,0xa23c4]
    assert not [r for r in alternate_callee if r['operands'].startswith('r6,') and r['mnemonic']!='cmp']
    # The observed construction path starts from seven zeroed words at sp+3c,
    # overwrites only first word and byte +4 directly, then copies byte +5.
    # This is NOT an interprocedural proof: callee alias stores are outside scope.
    result={'scope':'Local direct stores from 0xa7318 to wrapper call 0xa7468, direct stores in 0xa37ac, and direct input-pointer stores in alternate callee 0xa2234; transitive callees, alias memory, full alternate-branch state and live transport excluded.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'anchors':anchors,'outer_window':outer,
            'direct_sp_stores':direct_sp_stores,
            'a37ac_window':helper,
            'alternate_callee_a2234_window':alternate_callee,
            'alternate_callee_direct_r6_stores':direct_r6_stores,
            'direct_sp_store_overlap_source_plus_5':False,
            'a37ac_direct_store_through_source_r5':False,
            'conditional_local_packet_if_callees_preserve_source_plus_5':'02 00 0a 00 (00|80) 00'}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; no direct local store to source+5')


if __name__=='__main__':main()
