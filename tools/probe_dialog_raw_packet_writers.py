#!/usr/bin/env python3
"""Bounded triage of nearby stores after literal references to c14616d4."""
import json
import sys
from pathlib import Path

from trusted_image import Image


LITERALS=(0x2f6670,0x2f7c38,0x2f8b2c,0x2fa738,0x2fb74c,0x2fcaac,0x2fd170,0x2fd854)


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace probe')
    im=Image()
    result=[]
    for literal in LITERALS:
        for a in range(max(0x2000,literal-0x1008),min(0x43f800,literal+0xff8),4):
            row=im.disasm(a,a+4)[0]
            if row.get('literal',{}).get('vma')!=f'0x{literal:08x}':continue
            nearby=[]
            for candidate in im.disasm(a,a+0x80):
                m=candidate['mnemonic'];o=candidate['operands']
                if m.startswith(('str','stm')) and any(f'#{x}]' in o for x in ('2','3','4','5')):
                    nearby.append(candidate)
            if nearby:result.append({'literal':f'0x{literal:08x}','reference':row,'nearby_stores':nearby})
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps({'scope':'Triage only: syntactic stores within 0x80 bytes after exact literal loads; no alias or reachability proof.','candidates':result},indent=2)+'\n')
    print(len(result),'literal refs with nearby syntactic stores')
    for x in result:
        print(x['reference']['vma'],[(y['vma'],y['mnemonic'],y['operands']) for y in x['nearby_stores'][:4]])


if __name__=='__main__':main()
