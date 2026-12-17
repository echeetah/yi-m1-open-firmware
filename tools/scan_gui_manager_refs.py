#!/usr/bin/env python3
"""Find exact A32 literal readers of GUI manager base; no firmware execution."""
import json,struct
from pathlib import Path
from trusted_image import Image,BASES
im=Image();base=BASES['text'];blob=im.blobs['text'];value=0xc09bbf58
needle=struct.pack('<I',value)
lits=[];p=blob.find(needle)
while p>=0:
 if p%4==0:lits.append(base+p)
 p=blob.find(needle,p+1)
lits=set(lits)
readers=[]
for i,(w,) in enumerate(struct.iter_unpack('<I',blob[:len(blob)//4*4])):
 if ((w>>26)&3)!=1 or ((w>>25)&1)!=0 or ((w>>24)&1)!=1:continue
 if ((w>>22)&1)!=0 or ((w>>20)&1)!=1 or ((w>>16)&15)!=15:continue
 pc=base+i*4;lit=pc+8+(w&0xfff)*(1 if w&(1<<23) else -1)
 if lit in lits:readers.append({'pc':hex(pc),'literal':hex(lit),'rows':im.disasm(max(base,pc-0x10),pc+0x28)})
obj={'manager_base':hex(value),'literal_addresses':[hex(x) for x in sorted(lits)],'readers':readers}
out=Path('open-firmware/evidence/input-deep-manager-refs.json')
if out.exists():raise SystemExit('refuse overwrite')
out.write_text(json.dumps(obj,indent=2)+'\n')
print('literals',len(lits),'readers',len(readers))
for x in readers:
 print('READ',x['pc'])
 for r in x['rows']:print(r['vma'],r['mnemonic'],r['operands'])
