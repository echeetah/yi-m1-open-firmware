#!/usr/bin/env python3
"""Offline, bounded A32 audit of raw callback slots and GUI stack producer."""
import json
from pathlib import Path

from trusted_image import Image


im = Image()  # Verifies canonical section lengths and SHA-256 first.
out_path = Path('evidence/p2-dispatch-to-stack-v1.json')
if out_path.exists():
    raise SystemExit('refusing to overwrite evidence')

# Exact saved instructions for the conditional paths, not claims about RAM state.
expected = {
    0x1e7f0: '020057e3', 0x1e7f4: 'a500002a',
    0x1e9a8: '84549fe5', 0x1e9ac: '870187e0',
    0x1e9b0: '0082a0e1', 0x1e9d4: '9020a013',
    0x1e9dc: '74b8051b', 0x1eef8: '082091e5',
    0x1ecf0: '0600a0e1', 0x1ecf4: '32ff2fe1',
    0x14de30: '28008de5', 0x14de3c: '782090e5',
    0x14de40: '20108de2', 0x14de44: '32ff2fe1',
    0x316ac8: '0060a0e1', 0x316acc: '0150a0e1',
    0x1499c4: '080095e5', 0x1499e8: 'd9feffeb',
    0x14a0b4: '0040a0e1', 0x14956c: '080094e5',
    0x14961c: '080094e5', 0x149620: 'cd0700eb',
    0x14b574: '020183e7',
}
checks = []
for addr, raw in expected.items():
    row = im.disasm(addr, addr + 4)[0]
    assert row['bytes_hex'] == raw, (hex(addr), row['bytes_hex'], raw)
    checks.append(row)

assert im.u32(0xc09bbfd0) == 0x1499bc
assert im.read(0xc09b5750, 16).hex() == '00000000d000040001000000d1000400'
for a in (0xc140f3fc, 0xc140f48c, 0xc142459c):
    try:
        im.location(a)
    except ValueError:
        pass
    else:
        raise AssertionError('RAM address unexpectedly in saved sections: ' + hex(a))

callers = im.branch_candidates([0x1e7c8, 0x149554, 0x14b55c, 0xed8a4])
assert len(callers['0x0001e7c8']) == 28
assert [r['vma'] for r in callers['0x00149554']] == ['0x001499e8']
assert [r['vma'] for r in callers['0x0014b55c']] == ['0x00149620']
assert [r['vma'] for r in callers['0x000ed8a4']] == ['0x000edd1c']

windows = {
    'registration': (0x1e944, 0x1e9e0),
    'raw_dispatch': (0x1ecb0, 0x1ed90),
    'gui_object_delivery': (0x14de2c, 0x14de48),
    'gui_callback_entry': (0x1499bc, 0x149a08),
    'gui_stack_gate': (0x149554, 0x149628),
    'gui_stack_write': (0x14b55c, 0x14b5a4),
}
result = {
    'canonical_manifest': str(im.directory / 'MANIFEST.json'),
    'exact_checks': checks,
    'initialized_gui_callback_pointer': im.span(0xc09bbfd0, 4),
    'gui_code_rows': im.span(0xc09b5750, 16),
    'runtime_addresses_absent_from_saved_sections':
        ['0xc140f3fc', '0xc140f48c', '0xc142459c'],
    'direct_branch_candidates': callers,
    'windows': {k: im.disasm(*v) for k, v in windows.items()},
    'scope': 'saved A32 direct branches, exact bytes, initialized data; no runtime RAM or camera observation',
}
out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
print('exact checks', len(checks), 'direct caller counts',
      {k: len(v) for k, v in callers.items()})
