#!/usr/bin/env python3
"""Read-only, bounded byte trace for the initialized 0x400d0/1 GUI-code producer."""
import json
import sys
from pathlib import Path

from trusted_image import Image

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_gui_400d0_origin.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()  # verifies all canonical-section lengths and SHA-256 values

mapping = []
for i in range(12):
    a = 0xc09b5750 + i * 8
    raw = im.read(a, 1)[0]
    code = im.u32(a + 4)
    mapping.append(dict(index=i, address=f'0x{a:08x}', raw=f'0x{raw:02x}',
                        code=f'0x{code:08x}', bytes_hex=im.read(a, 8).hex()))
assert [(r['raw'], r['code']) for r in mapping] == [
    ('0x00', '0x000400d0'), ('0x01', '0x000400d1'),
    ('0x0f', '0x000400d2'), ('0x02', '0x000400d3'),
    ('0x05', '0x000400d5'), ('0x08', '0x000400d6'),
    ('0x09', '0x000400d7'), ('0x0a', '0x000400d8'),
    ('0x0b', '0x000400d9'), ('0x10', '0x000400da'),
    ('0x11', '0x000400db'), ('0xff', '0x00000000')]

mask = []
for i in range(13):
    a = 0x5282a8 + i * 8
    mask.append(dict(index=i, address=f'0x{a:08x}',
                     code=f'0x{im.u32(a):08x}', mask=f'0x{im.u32(a+4):08x}',
                     bytes_hex=im.read(a, 8).hex()))
assert (mask[0]['code'], mask[0]['mask']) == ('0x000400d0', '0x00000001')
assert (mask[1]['code'], mask[1]['mask']) == ('0x000400d1', '0x00000002')
assert (mask[-1]['code'], mask[-1]['mask']) == ('0x00000000', '0x00000000')

windows = {
    'input_to_code': (0xed8a4, 0xed934),
    'input_caller': (0xedd04, 0xedd30),
    'register_thunk': (0x11b9d8, 0x11b9e8),
    'queue_sender': (0x253b4, 0x25454),
    'queue_copy': (0x126d88, 0x126dd0),
    'queue_receive_copy': (0x126e60, 0x126e80),
    'queue_receive_caller': (0x252a0, 0x25330),
    'gui_dispatch': (0x14e3ac, 0x14e4b8),
    'gui_constructor': (0x14de18, 0x14de4c),
    'first_transform_start': (0x14df54, 0x14e014),
    'first_transform_end': (0x14e29c, 0x14e2b0),
}
rows = {name: im.disasm(start, end) for name, (start, end) in windows.items()}

def at(name, address, mnemonic=None, operand_fragment=None):
    row = next(r for r in rows[name] if int(r['vma'], 16) == address)
    if mnemonic is not None:
        assert row['mnemonic'] == mnemonic, row
    if operand_fragment is not None:
        assert operand_fragment in row['operands'], row
    return row

anchors = [
    ('input_to_code', 0xed8bc, 'ldrb', '[r0]'),
    ('input_to_code', 0xed8c0, 'ldrb', '[r4, #4]'),
    ('input_to_code', 0xed924, 'bl', '#0x11b9d8'),
    ('input_to_code', 0xed928, 'bl', '#0x253b4'),
    ('input_caller', 0xedd1c, 'bl', '#0xed8a4'),
    ('queue_sender', 0x2544c, 'bl', '#0x126d88'),
    ('queue_receive_caller', 0x252bc, 'bl', '#0x126e08'),
    ('queue_receive_caller', 0x25328, 'bleq', '#0x14e3ac'),
    ('gui_dispatch', 0x14e4b0, 'bl', '#0x14dd5c'),
    ('gui_constructor', 0x14de30, 'str', '[sp, #0x28]'),
    ('gui_constructor', 0x14de44, 'blx', 'r2'),
]
verified = [at(*anchor) for anchor in anchors]

obj = {
    'scope': 'static canonical sections only; no target execution',
    'initialized_input_code_table': mapping,
    'queue_allow_mask_table': mask,
    'verified_instruction_anchors': verified,
    'windows': rows,
    'direct_arm_branch_candidates': im.branch_candidates(
        [0xed8a4, 0x11b9d8, 0x253b4, 0x14e3ac, 0x1dc18]),
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
print(f'{len(mapping)} input rows, {len(mask)} mask rows, {len(verified)} instruction anchors')
