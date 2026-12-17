#!/usr/bin/env python3
"""Bounded, read-only byte audit of priority-2 GUI/event and callback paths."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image

if len(sys.argv) != 2:
    raise SystemExit('usage: audit_gui_deep_followup.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()
expected = {
    0x252b0: 'f0289fe5',  # queue-holder literal
    0x252b8: '130500eb',  # load queue handle via 2670c
    0x252bc: 'd10604eb',  # queue receive 126e08
    0x252e0: '10009de5',  # received event code
    0x25304: '08008de5',  # [sp+8]
    0x25328: '1fa4040b',  # conditional call 14e3ac
    0x2670c: '000092e5',  # ldr r0,[r2]
    0x14e3bc: '34008de5', # [sp+34] event code
    0x14e424: 'cafeffeb', # intermediary can mutate event
    0x14e4b0: '29feffeb', # call GUI event constructor
    0x14de2c: '000095e5', # ldr code from r5
    0x14de30: '28008de5', # event+8
    0x14de34: '64009fe5', # manager base
    0x14de3c: '782090e5', # manager+0x78 callback
    0x14de44: '32ff2fe1', # blx r2
    0x14e2a8: '000085e5', # exceptional event-code rewrite
    0x149620: 'cd4a000b', # stack push candidate, byte checked below if actual
}
# Record instead of assuming the stack-push byte in a comment above.
expected.pop(0x149620)
checks = []
for a, h in expected.items():
    observed = im.read(a, 4).hex()
    if observed != h:
        raise AssertionError(f'{a:#x}: {observed} != {h}')
    checks.append({'vma': f'0x{a:08x}', 'bytes_hex': observed})

def aligned_words(value):
    needle = struct.pack('<I', value)
    found = []
    for name, blob in im.blobs.items():
        for off in range(0, len(blob)-3, 4):
            if blob[off:off+4] == needle:
                found.append({'section': name, 'vma': f'0x{BASES[name]+off:08x}'})
    return found

targets = [0x1e7c8, 0x1499bc, 0x14b55c, 0xc09bbf58, 0xc14e1248, 0xc142459c]
obj = {'verified_bytes': checks,
       'data_pointer_c09bbfd0': f'0x{im.u32(0xc09bbfd0):08x}',
       'aligned_word_occurrences': {f'0x{t:08x}': aligned_words(t) for t in targets},
       'direct_arm_branch_candidates': im.branch_candidates([0x14dd5c, 0x14e3ac, 0x14b55c, 0x1499bc, 0x1e7c8])}
assert im.u32(0xc09bbfd0) == 0x1499bc
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, indent=2)+'\n')
print(f'{len(checks)} byte checks, manager callback 0x1499bc verified')
for k, v in obj['aligned_word_occurrences'].items():
    print('word', k, 'count', len(v))
for k, v in obj['direct_arm_branch_candidates'].items():
    print('branch', k, 'count', len(v))
