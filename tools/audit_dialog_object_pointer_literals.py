#!/usr/bin/env python3
"""Exact aligned literal and bounded PC-relative reference census for c14616d4."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


TARGET=0xc14616d4
EXPECTED=[0x2f6670,0x2f7c38,0x2f8b2c,0x2fa738,
          0x2fb74c,0x2fcaac,0x2fd170,0x2fd854]


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    literals=[]
    for name,blob in image.blobs.items():
        for off in range(0,len(blob)-3,4):
            if struct.unpack_from('<I',blob,off)[0]==TARGET:
                literals.append({'section':name,'vma':BASES[name]+off})
    assert [r['vma'] for r in literals]==EXPECTED,literals
    references={}
    for literal in EXPECTED:
        start=max(BASES['text'],(literal-0x1008)&~3)
        end=min(BASES['text']+len(image.blobs['text'])-4,literal+0xff8)
        refs=[]
        for address in range(start,end+1,4):
            row=image.disasm(address,address+4)[0]
            if row.get('literal',{}).get('vma')==f'0x{literal:08x}':
                refs.append(row)
        references[f'0x{literal:08x}']=refs
    result={'scope':'Exact aligned 32-bit target-word census across trusted .text/.rodata/.data and PC-relative ARM references in +/-0x1008 bytes of each .text literal. Computed aliases, runtime pointer stores and untrusted sections excluded.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'target':f'0x{TARGET:08x}',
            'literals':[{'section':r['section'],'vma':f"0x{r['vma']:08x}"} for r in literals],
            'references':references}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(literals)} exact literals; {sum(map(len,references.values()))} PC-relative references')


if __name__=='__main__':main()
