#!/usr/bin/env python3
"""Read-only bounded writer evidence for [c1409898], a C-recompute input."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

STATUS=0xc1409898
ANCHORS={
    0x2042c:('ldr','r1, [pc, #0x39c]'),
    0x20430:('ldr','r0, [pc, #0x39c]'),
    0x20438:('str','r0, [r1]'),
    0x1f0c8:('ldr','r1, [pc, #0x190]'),
    0x1f0cc:('mvn','r0, #2'),
    0x1f0d0:('str','r0, [r1]'),
    0x3de70:('ldr','r1, [pc, #-0x94]'),
    0x3de74:('mvn','r0, #2'),
    0x3de78:('str','r0, [r1]'),
    0x2a5c4:('push','{r4, r5, r6, r7, sl, fp, lr}'),
    0x2a628:('ldrb','r1, [sl]'),
    0x2a62c:('cmp','r1, #4'),
    0x2a630:('bne','#0x2a670'),
    0x2a644:('cmp','r7, #0'),
    0x2a648:('beq','#0x2a684'),
    0x2a64c:('ldr','r2, [pc, #0x50c]'),
    0x2a650:('ldr','r0, [r2]'),
    0x2a654:('cmn','r0, #1'),
    0x2a658:('cmnne','r0, #3'),
    0x2a65c:('cmpne','r0, #0'),
    0x2a660:('ldreq','r2, [pc, #0x4f8]'),
    0x2a664:('moveq','r0, #1'),
    0x2a668:('streq','r0, [r2]'),
    0x2b4b4:('bl','#0xef564'),
    0x2b4b8:('tst','r0, #8'),
    0x2b4bc:('bne','#0x2b504'),
    0x2b4c0:('tst','r0, #0x20'),
    0x2b4c4:('ldrne','r1, [pc, #0x56c]'),
    0x2b4c8:('mvnne','r0, #1'),
    0x2b4cc:('strne','r0, [r1]'),
    0x2b224:('ldr','r1, [pc, #-0x6cc]'),
    0x2b228:('ldr','r0, [r1]'),
    0x265e8:('bl','#0x2b224'),
    0x26614:('bhs','#0x26628'),
    0x26618:('bl','#0xf13a4'),
    0x3b56ac:('movne','r0, #1'),
    0x2664c:('str','r0, [r4]'),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image();anchors=[]
    for addr,want in ANCHORS.items():
        row=im.disasm(addr,addr+4)[0]
        assert (row['mnemonic'],row['operands'])==want,row
        anchors.append(row)
    for addr in (0x2042c,0x1f0c8,0x3de70,0x2a64c,0x2a660,0x2b4c4,0x2b224):
        assert im.disasm(addr,addr+4)[0]['literal']['u32']==f'0x{STATUS:08x}'
    assert im.disasm(0x20430,0x20434)[0]['literal']['u32']=='0xa1b2c3d4'
    assert im.disasm(0x2a624,0x2a628)[0]['literal']['u32']=='0xc1401188'

    hits=[]
    for name,blob in im.blobs.items():
        for i,(v,) in enumerate(struct.iter_unpack('<I',blob[:len(blob)//4*4])):
            if v==STATUS:hits.append(im.span(BASES[name]+i*4,4))
    assert len(hits)==42 and all(x['section']=='text' for x in hits)
    refs=[];blob=im.blobs['text']
    for i,(word,) in enumerate(struct.iter_unpack('<I',blob[:len(blob)//4*4])):
        addr=BASES['text']+i*4
        if ((word>>26)&3)!=1 or ((word>>25)&1) or ((word>>16)&15)!=15 or not ((word>>20)&1) or not ((word>>24)&1):continue
        offset=word&0xfff
        literal=addr+8+(offset if (word>>23)&1 else -offset)
        try:v=im.u32(literal)
        except ValueError:continue
        if v==STATUS:refs.append(im.disasm(addr,addr+4)[0])
    assert len(refs)==60

    result={
        'scope':'Exact saved status-address words and immediate A32 PC-literal readers in three trusted sections, plus selected proven direct stores. Not an exhaustive alias census or proof of runtime transitions.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'exact_status_address_words':hits,
        'pc_relative_ldr_refs':refs,
        'anchors':anchors,
        'windows':{
            'init_sentinel':im.disasm(0x20424,0x20440),
            'minus_three_writers':im.disasm(0x1f0c0,0x1f0d8)+im.disasm(0x3de70,0x3de80),
            'conditional_one_writer':im.disasm(0x2a5c4,0x2a680),
            'conditional_minus_two_writer':im.disasm(0x2b4b0,0x2b4d8),
            'C_status_reader_and_outcome':im.disasm(0x2b224,0x2b230)+im.disasm(0x265dc,0x26650),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; {len(hits)} exact words; {len(refs)} direct PC LDR refs')


if __name__=='__main__':main()
