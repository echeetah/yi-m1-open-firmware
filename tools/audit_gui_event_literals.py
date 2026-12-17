#!/usr/bin/env python3
"""Find A32 PC-relative loads of GUI event-code literals without firmware execution."""
import json
import struct
from pathlib import Path
from trusted_image import Image, BASES

img=Image(); blob=img.blobs['text']; base=BASES['text']
prior=json.loads(Path('open-firmware/evidence/input-producers-xrefs.json').read_text())
lits={int(r['vma'],16):key for key in ['0x000400d0','0x000400d1']
      for r in prior['exact_aligned_words'][key] if r['section']=='text'}
out={'literal_addresses':{hex(k):v for k,v in lits.items()},'readers':[]}
for i,(w,) in enumerate(struct.iter_unpack('<I',blob[:len(blob)//4*4])):
    if ((w>>26)&3)!=1 or ((w>>25)&1)!=0 or ((w>>24)&1)!=1:continue
    if ((w>>22)&1)!=0 or ((w>>20)&1)!=1 or ((w>>16)&15)!=15:continue
    pc=base+i*4
    lit=pc+8+(w&0xfff)*(1 if w&(1<<23) else -1)
    if lit not in lits:continue
    rows=img.disasm(max(base,pc-0x10),pc+0x34)
    out['readers'].append({'instruction':img.span(pc,4),'literal':hex(lit),
                           'value':lits[lit],'context':rows})
dst=Path('open-firmware/evidence/input-producers-gui-literal-readers.json')
if dst.exists():raise SystemExit('refuse overwrite')
dst.write_text(json.dumps(out,indent=2)+'\n')
print('count',len(out['readers']))
for r in out['readers']:
    print(r['instruction']['vma'],r['value'])
    for ins in r['context']:
        if any(x in ins['mnemonic'] for x in ['str','mov','ldr','bl']):
            print(' ',ins['vma'],ins['mnemonic'],ins['operands'])
