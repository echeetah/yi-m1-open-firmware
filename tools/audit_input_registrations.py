#!/usr/bin/env python3
"""Small caller windows for the runtime two-slot registration API."""
import json
from pathlib import Path
from trusted_image import Image

img=Image()
x=json.loads(Path('open-firmware/evidence/input-producers-xrefs.json').read_text())
calls=x['arm_branch_candidates']['0x0001e7c8']
out={'target':'0x0001e7c8','callers':[]}
for hit in calls:
    pc=int(hit['vma'],16)
    start=max(0x2000,pc-0x30)
    rows=img.disasm(start,pc+8)
    out['callers'].append({'call':hit,'rows':rows})
dst=Path('open-firmware/evidence/input-producers-registrations.json')
if dst.exists():raise SystemExit('refuse overwrite')
dst.write_text(json.dumps(out,indent=2)+'\n')
for c in out['callers']:
    print('CALL',c['call']['vma'])
    for r in c['rows']:
        lit=r.get('literal')
        print(r['vma'],r['mnemonic'],r['operands'],lit['u32'] if lit else '')
