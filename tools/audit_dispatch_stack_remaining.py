#!/usr/bin/env python3
"""Bounded, read-only source-byte audit of the input table and GUI stack."""
import json
from pathlib import Path

from trusted_image import Image


OUT = Path('open-firmware/evidence/dispatch-stack-remaining.json')
if OUT.exists():
    raise SystemExit('refusing to overwrite evidence')
im = Image()

# These exact machine bytes pin the local control/data-flow, not runtime state.
EXPECTED = {
    0x1e7f0: '020057e3',  # cmp index,2
    0x1e9d4: '9020a013',  # conditional size 0x90
    0x1e9dc: '74b8051b',  # conditional copy
    0x1ec10: '0c1095e5',  # second callback-like field +c
    0x1ec20: '31ff2fe1',  # indirect call
    0x1ecf4: '32ff2fe1',  # indirect raw callback +8
    0x5726c: '06008de9',  # +4/+8 source words
    0x57e50: '06008de9',
    0x58560: '06008de9',
    0x6ee2c: '06008de9',
    0xb2180: '06008de9',
    0x14961c: '080094e5', # event+8 into push argument
    0x149620: 'cd0700eb',
    0x14b574: '020183e7', # store code in indexed slot
}
checks = []
for addr, wanted in EXPECTED.items():
    row = im.disasm(addr, addr+4)[0]
    assert row['bytes_hex'] == wanted, (hex(addr), row['bytes_hex'], wanted)
    checks.append(row)

windows = {
    'initialize_record': (0x1eaf0, 0x1eb18),
    'api_copy': (0x1e944, 0x1ea08),
    'second_callback': (0x1ebf0, 0x1ec34),
    'raw_callback': (0x1ecb0, 0x1ed08),
    'slot0_source_a': (0x57240, 0x57278),
    'slot1_source': (0x57e20, 0x57e58),
    'slot0_source_b': (0x58540, 0x58568),
    'slot0_source_c': (0x6ee08, 0x6ee38),
    'slot0_source_d': (0xb216c, 0xb2198),
    'stack_gate': (0x149554, 0x149628),
    'stack_write': (0x14b51c, 0x14b5a4),
}
out = {
    'canonical_manifest': str(im.directory/'MANIFEST.json'),
    'checks': checks,
    'branch_candidates': im.branch_candidates([0x1e7c8, 0x14b55c]),
    'windows': {name: im.disasm(*ab) for name, ab in windows.items()},
}
OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2)+'\n')
print('exact_checks', len(checks))
for key, hits in out['branch_candidates'].items():
    print('branch_candidates', key, len(hits), [h['vma'] for h in hits])
