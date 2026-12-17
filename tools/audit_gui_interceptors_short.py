#!/usr/bin/env python3
"""Read-only short-entry windows for GUI code-transform candidates."""
import json
from pathlib import Path
from trusted_image import Image

im = Image()
starts = [0x15de3c, 0x14f47c, 0x150064, 0x150aa0, 0x161ff4]
out = {'manifest': str(im.directory/'MANIFEST.json'),
       'scope': 'first 0x100 bytes at each direct callee only; not whole functions',
       'windows': {f'0x{a:08x}': im.disasm(a,a+0x100) for a in starts}}
dest = Path('open-firmware/evidence/gui-interceptors-short.json')
if dest.exists():raise SystemExit('refusing overwrite')
dest.write_text(json.dumps(out,indent=2)+'\n')
print('captured',len(starts),'entry windows')
