#!/usr/bin/env python3
"""Bounded aligned-literal neighborhood around the runtime object pointer slot."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


EXPECTED={
    0x2f4fb8:0xc14616d0,
    0x2f6670:0xc14616d4,
    0x2f7c38:0xc14616d4,
    0x2f8b2c:0xc14616d4,
    0x2fa728:0xc14616d8,
    0x2fa72c:0xc14616dc,
    0x2fa738:0xc14616d4,
    0x2fb74c:0xc14616d4,
    0x2fcaac:0xc14616d4,
    0x2fd170:0xc14616d4,
    0x2fd198:0xc14616d8,
    0x2fd19c:0xc14616dc,
    0x2fd854:0xc14616d4,
    0x2fd888:0xc14616e0,
}


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    found={}
    for name,blob in image.blobs.items():
        for off in range(0,len(blob)-3,4):
            value=struct.unpack_from('<I',blob,off)[0]
            if 0xc14616c0<=value<=0xc14616e0:
                found[BASES[name]+off]=(name,value)
    assert {a:v for a,(_,v) in found.items()}==EXPECTED
    assert all(name=='text' for name,_ in found.values())
    refs={}
    for literal,value in EXPECTED.items():
        start=max(BASES['text'],(literal-0x1008)&~3)
        end=min(BASES['text']+len(image.blobs['text'])-4,literal+0xff8)
        rows=[]
        for address in range(start,end+1,4):
            row=image.disasm(address,address+4)[0]
            if row.get('literal',{}).get('vma')==f'0x{literal:08x}':rows.append(row)
        refs[f'0x{literal:08x}']=rows
    result={'scope':'Aligned words with value c14616c0..c14616e0 across trusted sections and exact PC-relative refs. Computed aliases, other literals and runtime pointer changes excluded.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'literals':[{'vma':f'0x{a:08x}','value':f'0x{v:08x}','section':name} for a,(name,v) in sorted(found.items())],
            'references':refs}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(found)} nearby aligned literals; {sum(map(len,refs.values()))} PC-relative refs')


if __name__=='__main__':main()
