#!/usr/bin/env python3
"""Address-bound direct and pointer references to GUI event constructor."""
import json,struct
from pathlib import Path
from trusted_image import Image,BASES
im=Image();targets=[0x14dd5c,0x14de2c,0x14de44,0x1499bc,0x14e3ac]
out={'branches':im.branch_candidates(targets),'exact_words':{}}
for v in targets:
 hits=[];n=struct.pack('<I',v)
 for name,blob in im.blobs.items():
  p=blob.find(n)
  while p>=0:
   if p%4==0:hits.append(im.span(BASES[name]+p,4))
   p=blob.find(n,p+1)
 out['exact_words'][hex(v)]=hits
p=Path('open-firmware/evidence/input-deep-event-constructor-refs-v2.json')
if p.exists():raise SystemExit('refuse overwrite')
p.write_text(json.dumps(out,indent=2)+'\n')
for k,v in out['branches'].items():print('branch',k,[q['vma'] for q in v])
for k,v in out['exact_words'].items():print('word',k,[(q['section'],q['vma']) for q in v])
