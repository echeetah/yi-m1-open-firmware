#!/usr/bin/env python3
"""Bounded aligned references for the two-slot input table and GUI stack."""
import json
import struct
from pathlib import Path
from trusted_image import Image, BASES

img=Image()
targets=[0x14b55c,0x14b534,0x14b5a4,0x1e7c8,0x1ebf0,0x1499bc,
         0xc140f3fc,0xc142459c,0x400d0,0x400d1]
out={'canonical_manifest':str(img.directory/'MANIFEST.json'),
     'section_lengths':{n:len(b) for n,b in img.blobs.items()},
     'exact_aligned_words':{},
     'arm_branch_candidates':img.branch_candidates(targets[:6])}
for target in targets[6:]:
    matches=[]
    needle=struct.pack('<I',target)
    for name,blob in img.blobs.items():
        pos=blob.find(needle)
        while pos>=0:
            if pos%4==0: matches.append(img.span(BASES[name]+pos,4))
            pos=blob.find(needle,pos+1)
    out['exact_aligned_words'][f'0x{target:08x}']=matches
dst=Path('open-firmware/evidence/input-producers-xrefs.json')
if dst.exists(): raise SystemExit('refuse overwrite')
dst.write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps({k:v for k,v in out.items() if k!='canonical_manifest'},indent=2))
