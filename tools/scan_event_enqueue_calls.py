#!/usr/bin/env python3
"""Aligned direct-call inventory for bounded GUI queue enqueue APIs."""
import json
from pathlib import Path
from trusted_image import Image
im=Image();targets=[0x253b4,0x2547c,0x254e8,0x25558,0x126d88,0x2670c]
branches=im.branch_candidates(targets)
out={'targets':{k:[{'call':r,'context':im.disasm(max(0x2000,int(r['vma'],16)-0x20),int(r['vma'],16)+8)} for r in v]
                for k,v in branches.items()}}
p=Path('open-firmware/evidence/input-deep-enqueue-callers.json')
if p.exists():raise SystemExit('refuse overwrite')
p.write_text(json.dumps(out,indent=2)+'\n')
for k,v in out['targets'].items():
 print(k,'count',len(v))
 for x in v: print(' ',x['call']['vma'])
