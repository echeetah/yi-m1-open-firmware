#!/usr/bin/env python3
"""Read-only cross-check of P2 dispatcher slots and GUI-code producers."""
import json
from pathlib import Path

from trusted_image import Image


OUT = Path('evidence/p2-dispatch-gui-completeness-v2.json')
if OUT.exists():
    raise SystemExit('refusing to overwrite evidence')
im = Image()

# Exact saved A32 bytes. These pin the stated local flows, not active RAM state.
expected = {
    0x1e7f0: '020057e3', 0x1e7f4: 'a500002a',
    0x1e9ac: '870187e0', 0x1e9b0: '0082a0e1',
    0x1e9d4: '9020a013', 0x1e9dc: '74b8051b',
    0x1ebf4: '020050e3', 0x1ebf8: '2700002a',
    0x1ec00: '800180e0', 0x1ec04: '005291e0',
    0x1eef8: '082091e5', 0x1ecf4: '32ff2fe1',
    0x5726c: '06008de9', 0x57e50: '06008de9',
    0x58560: '06008de9', 0x6ee2c: '06008de9',
    0xb2180: '06008de9',
    0x572c4: '0020a0e3', 0x572cc: '0100a0e3',
    0x57e4c: '0140a0e3', 0x57e94: '0420a0e1',
    0x57e98: '0400a0e1', 0x585e0: '236d00eb',
    0x6ee30: '0f1300eb', 0xb2184: '0100a0e3',
    0xb218c: '0020a0e3', 0x73a74: '0ec0a0e1',
    0x73a78: '18720beb', 0x73a7c: '0100a0e3',
    0x3502e0: '0d10a0e1', 0x3502e4: '0020a0e3',
    0x3502e8: '0ef0a0e1',
    0xeda60: '0400cde5', 0xedb44: '2040cde5',
    0xed8c0: '0420d4e5', 0xed928: 'a1defceb',
    0x14de30: '28008de5', 0x14de40: '20108de2',
    0x14de44: '32ff2fe1',
    0x14961c: '080094e5', 0x149620: 'cd0700eb',
    0x14b574: '020183e7',
}
checks = []
for addr, value in expected.items():
    row = im.disasm(addr, addr + 4)[0]
    assert row['bytes_hex'] == value, (hex(addr), row['bytes_hex'], value)
    checks.append(row)

prepared = [
    (0x57260, 0x57264, 0x56fd4, 0x57240, 0x572d0, 0),
    (0x57e44, 0x57e48, 0x57c2c, 0x57e20, 0x57e9c, 1),
    (0x58554, 0x58558, 0x58230, 0x58540, 0x585e4, 0),
    (0x6ee20, 0x6ee24, 0x6eb18, 0x6eccc, 0x6ee34, 0),
    (0xb2174, 0xb2178, 0xb2098, 0xb2118, 0xb2190, 0),
]
registrations = []
for at8, at4, ptr4, ptr8, call, slot in prepared:
    a, b = im.disasm(at8, at8 + 4)[0], im.disasm(at4, at4 + 4)[0]
    assert a['literal']['u32'] == f'0x{ptr8:08x}'
    assert b['literal']['u32'] == f'0x{ptr4:08x}'
    registrations.append(dict(call=f'0x{call:08x}', slot=slot,
                              field4=f'0x{ptr4:08x}', field8=f'0x{ptr8:08x}',
                              loads=[a, b]))

raw_table = im.read(0xc09b5750, 16)
assert raw_table.hex() == '00000000d000040001000000d1000400'
ram_base = 0xc140f3fc
try:
    im.location(ram_base)
except ValueError:
    pass
else:
    raise AssertionError('runtime table unexpectedly in canonical saved sections')

callers = im.branch_candidates([0x1e7c8, 0xed8a4, 0x14b55c])
assert len(callers['0x0001e7c8']) == 28
assert [c['vma'] for c in callers['0x000ed8a4']] == ['0x000edd1c']
assert [c['vma'] for c in callers['0x0014b55c']] == ['0x00149620']

windows = {
    'slot_api': (0x1e7e8, 0x1e804),
    'slot_copy': (0x1e944, 0x1e9e0),
    'slot_dispatch': (0x1ecd8, 0x1ecf8),
    'slot_helper': (0x73a74, 0x73a84),
    'slot_helper_target': (0x3502e0, 0x3502ec),
    'gui_byte_zero': (0xeda54, 0xeda64),
    'gui_byte_one': (0xedb3c, 0xedb4c),
    'gui_table_match': (0xed8a4, 0xed8d0),
    'gui_event_field': (0x14de24, 0x14de48),
    'stack_source': (0x14960c, 0x149624),
    'stack_write': (0x14b560, 0x14b584),
}
out = dict(canonical_manifest=str(im.directory/'MANIFEST.json'),
           exact_checks=checks, known_preparations=registrations,
           initial_gui_rows=im.span(0xc09b5750, 16),
           runtime_table_unmapped_in_saved_sections=True,
           direct_branch_candidates=callers,
           windows={k: im.disasm(*v) for k, v in windows.items()},
           limit='direct A32 branch scan and saved bytes; runtime pointers/gates unknown')
OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n')
print('checks', len(checks), 'known preparations', len(registrations),
      'direct callers', {k: len(v) for k, v in callers.items()})
