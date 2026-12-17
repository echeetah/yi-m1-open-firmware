#!/usr/bin/env python3
"""Capture exact bounded windows supporting the GUI queue follow-up report."""
import json
import sys
from pathlib import Path
from trusted_image import Image

if len(sys.argv) != 2:
    raise SystemExit('usage: capture_gui_queue_followup.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()
ranges = {
    'queue_receive': (0x126e08, 0x126e80),
    'pre_receive_helper': (0x30562c, 0x305638),
    'queue_handle_helper': (0x2670c, 0x26718),
    'gui_state_initial_value': (0x166e50, 0x166e80),
    'gui_state_capture_value': (0x1668c4, 0x1668ec),
}
obj = {'ranges': {k: im.disasm(*v) for k, v in ranges.items()},
       'mask_pairs': [{'vma': f'0x{a:08x}', 'code': f'0x{im.u32(a):08x}',
                       'mask': f'0x{im.u32(a+4):08x}', 'bytes_hex': im.read(a, 8).hex()}
                      for a in (0x5282a8, 0x5282b0)]}
assert [(q['code'], q['mask']) for q in obj['mask_pairs']] == [
    ('0x000400d0', '0x00000001'), ('0x000400d1', '0x00000002')]
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, indent=2)+'\n')
print('5 bounded code windows and 2 exact mask pairs captured')
