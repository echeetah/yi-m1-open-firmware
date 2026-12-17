#!/usr/bin/env python3
"""Bounded read-only context for NAND erase-helper entry routes."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_erase_entry_routes.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()
ranges = {
    'early_functions': (0x7200, 0x7490),
    'bbt_helper': (0x6c5c, 0x6e60),
    'mid_functions': (0x747c, 0x7f00),
    'direct_erase_8014': (0x7f00, 0x8120),
    'selector_30_route': (0x9608, 0x9ba8),
    'selector_30_late_helper': (0x89e0, 0x8a80),
    'other_controller_route': (0xa200, 0xabb0),
    'dead_candidate_aa50': (0xaa20, 0xaa5c),
    'other_driver_function': (0xca00, 0xce00),
    'partition_zero_entry': (0xc220, 0xc260),
    'direct_erase_ceac': (0xce00, 0xcef0),
}
windows = {name: im.disasm(a, b) for name, (a, b) in ranges.items()}
xrefs = im.branch_candidates([0x6c5c, 0x723c, 0x747c, 0x77a8, 0x7a70, 0x80f4,
                              0xa5e4, 0xaa7c,
                              0x9b5c, 0x9b60,
                              0x6948, 0x6bc4, 0x8360, 0xbeec, 0xc234])
mode_offsets = im.read(0x43f978, 0x18)
mode_bytes = im.read(0x43f992, 0x0c)
dispatch = []
for i in range(12):
    # 0x18e764 subtracts (2*index + 4) from the byte-key base 0x43f992.
    # The 16-bit offsets therefore appear in reverse key order before it.
    j = 11 - i
    off = int.from_bytes(mode_offsets[2*j:2*j+2], 'little')
    dispatch.append(dict(index=i, mode=f'0x{mode_bytes[i]:02x}',
                         offset=f'0x{off:04x}', target=f'0x{0x8b8c+off:08x}'))
assert next(r for r in dispatch if r['mode'] == '0x30')['target'] == '0x00009608'
assert next(r for r in dispatch if r['mode'] == '0x20')['target'] == '0x00008b8c'
assert next(r for r in dispatch if r['mode'] == '0xff')['target'] == '0x00009330'
anchors = {
    0x8b78: ('bl', '#0x18e764'),
    0x18e794: ('subeq', 'r0, r0, r1'),
    0x18e798: ('ldrheq', '[r0]'),
    0x9608: ('bl', '#0x8360'),
    0x960c: ('b', '#0x9308'),
    0x9330: ('mov', 'r0, #1'),
    0x9334: ('b', '#0x9b60'),
    0x9b5c: ('mov', 'r0, #0'),
    0x9b60: ('bl', '#0x77a8'),
    0x79c4: ('mov', 'r0, #0'),
    0x79c8: ('strb', '[sp, #6]'),
    0x7fac: ('strbeq', '[sp, #6]'),
    0x8014: ('bl', '#0x6948'),
    0x8a0c: ('bl', '#0x7098'),
    0x8a10: ('cmp', 'r0, #0'),
    0x8a20: ('beq', '#0x8a5c'),
    0x8a40: ('bl', '#0x6c5c'),
    0x709c: ('movs', 'r4, r0'),
    0x70a0: ('popeq', 'pc'),
    0x6c5c: ('push', 'lr'),
    0x6c90: ('beq', '#0x6ca4'),
    0x6ca0: ('blo', '#0x6cb8'),
    0x6cbc: ('mov', 'r0, #0x60'),
    0x6cc4: ('ldr', '[pc, #0x234]'),
    0x6ccc: ('strh', '[r4, #0x10]'),
    0x6cf4: ('mov', 'r0, #0xd0'),
    0x6cfc: ('strh', '[r4, #0x18]'),
    0xaa34: ('mov', 'r0, #0'),
    0xaa38: ('ands', 'r0, r0, #0xff'),
    0xaa3c: ('beq', '#0xaa58'),
    0xaa50: ('bl', '#0x6bc4'),
    0xaba0: ('bl', '#0x723c'),
    0x7470: ('bleq', '#0x6948'),
    0xc234: ('push', 'lr'),
    0xceac: ('bl', '#0x6948'),
    0x235a7c: ('bl', '#0xc234'),
    0x2358f4: ('bl', '#0xaa7c'),
    0x235d00: ('bl', '#0xaa7c'),
}
verified = []
for address, (mnemonic, operand_fragment) in anchors.items():
    row = im.disasm(address, address + 4)[0]
    assert row['mnemonic'] == mnemonic and operand_fragment in row['operands'], row
    verified.append(row)
obj = dict(scope='static canonical sections; target/device never executed',
           manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
           windows=windows, direct_arm_branch_candidates=xrefs,
           verified_instruction_anchors=verified,
           mode_table=dict(bytes_hex=mode_bytes.hex(), offset_bytes_hex=mode_offsets.hex(),
                           rows=dispatch))
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, indent=2) + '\n')
print('windows', len(windows), 'instructions', sum(map(len, windows.values())))
