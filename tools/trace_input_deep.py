#!/usr/bin/env python3
"""Small read-only windows for priority-2 producer follow-up."""
import json
import sys
from pathlib import Path
from trusted_image import Image

RANGES={
 'gui_init':[(0x149e20,0x14a0d0),(0x1491d0,0x149250),(0x148f90,0x1490b0)],
 'raw_handlers':[(0x1d958,0x1d9c8),(0x18d00,0x18d24),(0x1e7c8,0x1e86c)],
 'gui_event':[(0x14a0d0,0x14a220),(0x1490b0,0x1491d0)],
 'event_constructor':[(0x14dd30,0x14de94),(0x14dbd0,0x14dcb0)],
 'event_entry':[(0x14de94,0x14df10),(0x14df10,0x14df90)],
 'event_caller':[(0x14e420,0x14e530)],
 'event_queue':[(0x14df54,0x14e420)],
 'event_source':[(0x192c40,0x192c80),(0x14e3ac,0x14e4b8)],
 'event_queue_caller':[(0x252a0,0x25370)],
 'queue_producers':[(0x25340,0x25660),(0x25c20,0x25e80),(0x26530,0x26730)],
}

if len(sys.argv)!=3 or sys.argv[1] not in RANGES:raise SystemExit('group output.json')
group,out=sys.argv[1],Path(sys.argv[2]);
if out.exists():raise SystemExit('refuse overwrite')
im=Image(); obj={'group':group,'ranges':[]}
for lo,hi in RANGES[group]:obj['ranges'].append({'lo':hex(lo),'hi':hex(hi),'rows':im.disasm(lo,hi)})
out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(obj,indent=2)+'\n')
for q in obj['ranges']:
 print('RANGE',q['lo'])
 for r in q['rows']:
  lit=r.get('literal')
  print(r['vma'],r['bytes_hex'],r['mnemonic'],r['operands'],lit.get('u32','') if lit else '')
