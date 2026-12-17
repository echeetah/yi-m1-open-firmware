#!/usr/bin/env python3
"""Bounded read-only census of all direct A32 callers of input API 0x1e7c8."""
import json
from pathlib import Path

from trusted_image import Image


OUT = Path('evidence/p2-dispatch-28-callsite-census.json')
if OUT.exists():
    raise SystemExit('refusing to overwrite evidence')
im = Image()

# The labels are an explicit manual data-flow audit of the preserved windows.
# They are not a claim about indirect calls or active camera RAM.
rows = [
    (0x16af0, '0x20', '0 via 0x148f98', None),
    (0x187d8, '0x10', '0 via 0x18d18→0x148f98', None),
    (0x18854, '0x10', '0 via 0x18d18→0x148f98', None),
    (0x1d9b0, '0x10', '0 via 0x18d18→0x148f98', None),
    (0x1ecd0, '0x10', '0 from r5=0', None),
    (0x1ed60, '4 / 8 / 0x102', 'r5 loop index 0/1', None),
    (0x1ed80, '2, conditional NE', '0 via 0x1ef04 with r5=0', None),
    (0x1edb4, '0x10', 'r4 input index', None),
    (0x1edc8, '4 via 0x3bd324', 'r4 input index', None),
    (0x1edd4, '2 via 0x126180', 'r4 input index', None),
    (0x1ede8, '0x10', 'wrapper input via 0x18f63c', None),
    (0x1edfc, '2, conditional EQ', 'r4 input index', None),
    (0x507a0, '0x20', '0 via 0x148f98', None),
    (0x50c34, '0x20', '0 at 0x50c24', None),
    (0x50cb4, '0x20', '0 via 0x14114→0x3277cc', None),
    (0x510bc, '0x20', '0 via 0x148f98', None),
    (0x52f74, '0x20', 'runtime return of 0x1e6a4 via 0xb21c8', None),
    (0x572d0, '1', '0 at 0x572c4', 0),
    (0x57e9c, '1', '1 from r4=1 at 0x57e4c', 1),
    (0x585d0, '0x10', '0 via 0x3502e0', None),
    (0x585e4, '1 via 0x73a74', '0 via 0x3502e0', 0),
    (0x58f6c, '0x10 via 0x350380', '0 from r6=0', None),
    (0x5ae60, '0x10', 'unresolved incoming r2', None),
    (0x6ee34, '1 via 0x73a74', '0 via 0x3502e0', 0),
    (0x984e0, '0x10', '0 via 0x18d18→0x148f98', None),
    (0xb20ac, '0x20', 'runtime return of 0x1e6a4 via 0xb21c8', None),
    (0xb2138, '4, conditional EQ', '0 via conditional 0xb21f0', None),
    (0xb2190, '1', '0 at 0xb218c', 0),
]
expected_callers = [a for a, _, _, _ in rows]
actual = [int(x['vma'], 16) for x in im.branch_candidates([0x1e7c8])['0x0001e7c8']]
assert actual == expected_callers, (actual, expected_callers)

anchors = {
    0x3fdee0: ('mov', 'r6, r0'),
    0x1e964: ('tst', 'r6, #1'),
    0x1e968: ('beq', '#0x1ea28'),
    0x1e9d4: ('movne', 'r2, #0x90'),
    0x1e9dc: ('blne', '#0x18cbb4'),
    0x148f98: ('mov', 'r2, #0'),
    0x18d20: ('mov', 'r0, #0x10'),
    0x1ee84: ('mov', 'r1, #0'),
    0x1ee88: ('mov', 'r0, #0x10'),
    0x3502e4: ('mov', 'r2, #0'),
    0x350380: ('mov', 'r4, r0'),
    0x350384: ('mov', 'r0, #0x10'),
    0x73a7c: ('mov', 'r0, #1'),
    0x3bd328: ('mov', 'r0, #4'),
    0x126184: ('mov', 'r0, #2'),
    0x14114: ('mov', 'r2, #0'),
    0x3277cc: ('mov', 'r1, r2'),
    0xb21c8: ('mov', 'r1, #0'),
    0xb21cc: ('mov', 'r2, r0'),
    0xb21f0: ('moveq', 'r2, #0'),
    0xb2134: ('moveq', 'r0, #4'),
    0x1ed00: ('mov', 'r2, r5'),
    0x1ef08: ('movne', 'r2, r5'),
    0x18f640: ('mov', 'r2, r4'),
}
checked = []
for addr, (mnemonic, operands) in anchors.items():
    x = im.disasm(addr, addr + 4)[0]
    assert (x['mnemonic'], x['operands']) == (mnemonic, operands), (hex(addr), x)
    checked.append(x)

known_record = {
    0x572d0: (0x56fd4, 0x57240),
    0x57e9c: (0x57c2c, 0x57e20),
    0x585e4: (0x58230, 0x58540),
    0x6ee34: (0x6eb18, 0x6eccc),
    0xb2190: (0xb2098, 0xb2118),
}
out_rows = []
for addr, flag, slot_source, slot in rows:
    d = dict(call=f'0x{addr:08x}', r0_flags=flag, r2_index=slot_source,
             record_copy_possible=(slot is not None),
             caller_window=im.disasm(addr - 48, addr + 4))
    if slot is not None:
        p4, p8 = known_record[addr]
        d.update(slot=slot, source_record_plus4=f'0x{p4:08x}',
                 source_record_plus8=f'0x{p8:08x}',
                 source_record_plus_c='not resolved at copy time')
    else:
        d['record_reason'] = 'r0 bit 0 clear; API copy path 0x1e964–0x1e9dc not taken'
    out_rows.append(d)
assert sum(x['record_copy_possible'] for x in out_rows) == 5

out = dict(canonical_manifest=str(im.directory/'MANIFEST.json'),
           scope='all 28 direct ARM-aligned branch candidates to 0x1e7c8 in saved canonical text',
           anchors=checked, rows=out_rows,
           helper_windows={name: im.disasm(a, b) for name, a, b in [
               ('api_flag', 0x1e944, 0x1e984),
               ('api_copy', 0x1e9a8, 0x1e9e0),
               ('default_zero_index', 0x148f98, 0x148fa4),
               ('flag16', 0x18d18, 0x18d28),
               ('flag16_helper', 0x1ee84, 0x1ee90),
               ('record_helper', 0x73a74, 0x73a84),
               ('record_helper_target', 0x3502e0, 0x3502ec),
               ('return_flag4', 0x3bd324, 0x3bd330),
               ('return_flag2', 0x126180, 0x12618c),
               ('loop_dispatch', 0x1ecf8, 0x1ed84),
           ]},
           limit='No indirect-call census, alias-writer proof, or runtime slot snapshot')
OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n')
print('direct callers', len(out_rows), 'record-copy preparations',
      sum(x['record_copy_possible'] for x in out_rows), 'anchors', len(checked))
