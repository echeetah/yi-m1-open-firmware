#!/usr/bin/env python3
"""Read-only, bounded evidence for the packet-to-GUI halfword route."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_packet_gui_origin.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()

def row(addr):
    return im.disasm(addr, addr + 4)[0]

def check(addr, mnemonic, operands=None, literal=None):
    ins = row(addr)
    assert ins['mnemonic'] == mnemonic, (hex(addr), ins)
    if operands is not None:
        assert ins['operands'] == operands, (hex(addr), ins)
    if literal is not None:
        assert ins['literal']['u32'] == f'0x{literal:08x}', (hex(addr), ins)
    return ins

anchors = [
    # 18-byte packet read, coordinate/event normalization, enqueue.
    (0x323838, 'mov', 'r0, r7', None),
    (0x32383c, 'bl', '#0x322c64', None),
    (0x322c80, 'mov', 'r1, sp', None),
    (0x322c84, 'mov', 'r2, #0x12', None),
    (0x322c88, 'mov', 'r0, #0', None),
    (0x322c8c, 'bl', '#0x322b80', None),
    (0x322bb8, 'bl', '#0x22b804', None),
    (0x322bc0, 'bl', '#0x22b84c', None),
    (0x322cb0, 'strb', 'r1, [r5]', None),
    (0x322cd0, 'strh', 'r1, [r5, #2]', None),
    (0x32385c, 'bl', '#0x18f07c', None),
    (0x18f07c, 'mov', 'r1, r7', None),
    (0x18f080, 'mov', 'r0, sl', None),
    (0x323860, 'bl', '#0x322da8', None),
    (0x323864, 'mov', 'r1, sl', None),
    (0x323868, 'add', 'r0, sp, #8', None),
    (0x32386c, 'bl', '#0x323444', None),
    (0x323454, 'bl', '#0x323978', None),
    (0x323978, 'mov', 'r6, r1', None),
    (0x3235cc, 'strh', 'fp, [r5, #0xc]', None),
    (0x323888, 'add', 'r0, sp, #8', None),
    (0x32388c, 'bl', '#0x32364c', None),
    (0x32366c, 'mov', 'r2, #0x10', None),
    (0x323670, 'ldr', 'r3, [pc, #-0x640]', 0xc1469a54),
    (0x323678, 'mov', 'r1, r6', None),
    (0x32367c, 'add', 'r0, r3, r0, lsl #4', None),
    (0x323680, 'bl', '#0x18cbb4', None),
    # Ring receive, mutable table, and halfword written to normalized record.
    (0x3224e4, 'bl', '#0x395ea8', None),
    (0x3224e8, 'ldr', 'r6, [pc, #0xb50]', 0xc159cc5c),
    (0x322500, 'bne', '#0x322530', None),
    (0x322530, 'ldr', 'r1, [pc, #0xb00]', 0xc1469a54),
    (0x322538, 'bl', '#0x323934', None),
    (0x323934, 'mov', 'r2, #0x10', None),
    (0x323938, 'add', 'r1, r1, r0, lsl #4', None),
    (0x32393c, 'mov', 'r0, sp', None),
    (0x32253c, 'bl', '#0x18dbb0', None),
    (0x322568, 'mov', 'r2, #0x10', None),
    (0x32256c, 'ldr', 'r1, [pc, #0xad0]', 0xc09dff0c),
    (0x322570, 'bl', '#0x163544', None),
    (0x322654, 'ldrsh', 'r0, [sp, #0xc]', None),
    (0x322658, 'ldr', 'r1, [pc, #0x9e8]', 0xc09dfe58),
    (0x32265c, 'ldr', 'r0, [r1, r0, lsl #2]', None),
    (0x322664, 'strh', 'r0, [r5, #4]', None),
    (0x322440, 'ldr', 'ip, [pc, #0x7c]', 0xc09dfe58),
    (0x322448, 'str', 'r3, [ip, r1, lsl #2]', None),
    (0xed2bc, 'mov', 'r0, sp', None),
    (0xed2c0, 'bl', '#0x32243c', None),
    # Same normalized record is used by edb80; edc40 archives it when bounded.
    (0xedbf4, 'add', 'r0, sp, #0x14', None),
    (0xedbf8, 'bl', '#0xed0c8', None),
    (0xed0e4, 'bl', '#0x3224d0', None),
    (0xed0f0, 'cmp', 'r0, #0x12', None),
    (0xedc10, 'bl', '#0xeceb0', None),
    (0xedc18, 'bl', '#0xed3b0', None),
    (0xedc24, 'cmp', 'r0, #0x14', None),
    (0xedc28, 'bhs', '#0xedc50', None),
    (0xedc40, 'bl', '#0x18dbb0', None),
    (0xedc50, 'ldrsh', 'r5, [sp, #0x18]', None),
    (0xedc5c, 'bl', '#0xed570', None),
]
checked = [check(*v) for v in anchors]

table = [im.u32(0xc09dfe58 + i*4) for i in range(19)]
assert table == list(range(19))
assert im.read(0xc09dff0c, 16).hex() == '0000ffffffff0000ffffffff09000000'
assert [v['vma'] for v in im.branch_candidates([0x32364c])['0x0032364c']] == ['0x0032388c']
assert [v['vma'] for v in im.branch_candidates([0x32243c])['0x0032243c']] == ['0x000ed2c0']

windows = {
    'packet_read_and_dispatch': (0x323820, 0x3238ac),
    'transport_request': (0x322b80, 0x322bcc),
    'packet_decode': (0x322c64, 0x322d4c),
    'record_decode': (0x322da8, 0x322e88),
    'record_build': (0x323444, 0x3235d8),
    'ring_write': (0x32364c, 0x3236b8),
    'ring_read_and_map': (0x3224d0, 0x322674),
    'mutable_table_writer': (0x32243c, 0x322458),
    'mutable_table_caller': (0xed280, 0xed2cc),
    'parent_consumer': (0xedbf4, 0xedcb0),
}
result = {
    'scope': 'static conditional packet→ring→normalized halfword path; not physical button mapping or runtime table value',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'checked_anchors': checked,
    'initialized_type_table_first_19': table,
    'initialized_fallback_16': im.span(0xc09dff0c, 16),
    'direct_callers_0x32364c': im.branch_candidates([0x32364c])['0x0032364c'],
    'direct_callers_0x32243c': im.branch_candidates([0x32243c])['0x0032243c'],
    'windows': {key: im.disasm(*span) for key, span in windows.items()},
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(result, indent=2) + '\n')
print('anchors', len(checked), 'initialized_table_words', len(table))
