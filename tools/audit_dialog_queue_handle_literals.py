#!/usr/bin/env python3
"""Read-only exact-literal and direct-PC-store census for six queue handles."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


POOL={
    0xc09d9a38:(0x2d9704,[0x2d8de8,0x2d9024,0x2d926c]),
    0xc09d9a84:(0x2d9708,[0x2d8dec,0x2d9028,0x2d9348]),
    0xc09d9a58:(0x2d9710,[0x2d8f00,0x2d90b4,0x2d92f8]),
    0xc09d9a88:(0x2d970c,[0x2d8efc,0x2d90b8,0x2d935c]),
    0xc09d9a5c:(0x2d9718,[0x2d8fc0,0x2d914c,0x2d930c]),
    0xc09d9a8c:(0x2d9714,[0x2d8fbc,0x2d9150,0x2d9370]),
}


def main():
    target=Path(sys.argv[1])
    if target.exists():raise SystemExit('refusing to replace evidence')
    im=Image();rows=[]
    for address,(pool_pc,expected_uses) in POOL.items():
        sequence=struct.pack('<I',address);occ=[]
        for name,blob in im.blobs.items():
            start=0
            while True:
                pos=blob.find(sequence,start)
                if pos<0:break
                occ.append({'section':name,'vma':f'0x{BASES[name]+pos:08x}',
                            'offset':pos})
                start=pos+1
        assert occ==[{'section':'text','vma':f'0x{pool_pc:08x}',
                      'offset':pool_pc-BASES['text']}],(hex(address),occ)
        uses=[]
        # A32 immediate PC-relative references may use positive or negative
        # displacement. Inspect both sides of the pool, beyond the 12-bit
        # displacement span once the architectural PC+8 bias is included.
        for x in im.disasm(pool_pc-0x1008,pool_pc+0x1008):
            lit=x.get('literal')
            if lit and int(lit['vma'],16)==pool_pc:
                uses.append(int(x['vma'],16))
        assert uses==expected_uses,(hex(address),uses)
        assert im.u32(address)==0xffffffff
        rows.append({'handle_word':im.span(address,4),
                     'literal_word':im.span(pool_pc,4),
                     'all_exact_byte_occurrences':occ,
                     'pc_literal_load_uses':[im.disasm(a,a+20) for a in uses]})

    # A32 STR/STRB, immediate pre-index PC as base; this syntactic class can
    # be checked over all aligned words without disassembling large regions.
    pc_store_overlaps=[];b=im.blobs['text']
    for i,(word,) in enumerate(struct.iter_unpack('<I',b[:len(b)//4*4])):
        if word&0x0e100000!=0x04000000 or (word>>16)&15!=15:continue
        if not word&0x01000000:continue
        pc=BASES['text']+4*i
        offset=word&0xfff
        addr=pc+8+(offset if word&0x00800000 else -offset)
        width=1 if word&0x00400000 else 4
        for handle in POOL:
            if addr<handle+4 and handle<addr+width:
                pc_store_overlaps.append({'instruction':im.disasm(pc,pc+4)[0],
                                          'handle':f'0x{handle:08x}',
                                          'effective_address':f'0x{addr:08x}',
                                          'width':width})
    assert not pc_store_overlaps,pc_store_overlaps
    result={'scope':'Exact 4-byte occurrence and PC-literal-load search across trusted text/rodata/data; aligned A32 immediate pre-index PC-base STR/STRB overlap search. Computed, register-offset, halfword, block-copy, indirect and other-section writers remain open.',
            'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'handle_rows':rows,
            'direct_pc_store_overlaps':pc_store_overlaps,
            'decoded_text_bytes_scanned':len(b)}
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('six handles: one exact literal each, 18 PC-literal loads, '
          'zero direct PC-base STR/STRB overlaps')


if __name__=='__main__':main()
