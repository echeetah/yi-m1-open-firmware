#!/usr/bin/env python3
"""Read-only disassembly of registration-initializer and callback-field helpers."""
import json
from pathlib import Path
from trusted_image import Image

im = Image()
ranges = {
    'record_init': (0x1eaf8, 0x1eb24),
    'record_init_inner': (0x1eea0, 0x1eeb8),
    'byte_fill': (0x18e000, 0x18e04c),
    'zero_fill_entry': (0x18dafc, 0x18db54),
    'zero_fill_words': (0x18df70, 0x18e000),
    'second_callback_test': (0x18df50, 0x18df80),
    'raw_callback_test': (0x1eef0, 0x1ef14),
}
out = {'canonical_manifest': str(im.directory/'MANIFEST.json'),
       'windows': {k: im.disasm(*v) for k, v in ranges.items()}}
dest = Path('open-firmware/evidence/dispatch-slot-helpers-v2.json')
if dest.exists(): raise SystemExit('refusing to overwrite')
dest.write_text(json.dumps(out, indent=2)+'\n')
print('captured', sum(len(v) for v in out['windows'].values()), 'instructions')
