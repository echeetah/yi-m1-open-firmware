#!/usr/bin/env python3
"""Bounded byte-level audit of the GUI history-copy direction and counter."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_gui_history_direction.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()

def row(a):
    return im.disasm(a, a+4)[0]

def check(a, mnemonic, operands=None, literal=None):
    v = row(a)
    assert v['mnemonic'] == mnemonic, (hex(a), v)
    if operands is not None:
        assert v['operands'] == operands, (hex(a), v)
    if literal is not None:
        assert v['literal']['u32'] == f'0x{literal:08x}', (hex(a), v)
    return v

checks = [
    # Actual memcpy direction: r0 is destination; r1 is source.
    (0x18dbcc, 'ldrb', 'r3, [r1], #1', None),
    (0x18dbd0, 'strb', 'r3, [r0], #1', None),
    (0x18dc08, 'ldm', 'r1!, {r3, r5, ip, lr}', None),
    (0x18dc0c, 'stm', 'r0!, {r3, r5, ip, lr}', None),
    # Bounded 24-byte writes of current stack record to history RAM.
    (0xedc1c, 'ldr', 'r1, [pc, #-0x2c4]', 0xc14c9472),
    (0xedc20, 'ldrb', 'r0, [r1]', None),
    (0xedc24, 'cmp', 'r0, #0x14', None),
    (0xedc28, 'bhs', '#0xedc50', None),
    (0xedc2c, 'add', 'r1, sp, #0x14', None),
    (0xedc30, 'ldr', 'r2, [pc, #-0x2d4]', 0xc142142c),
    (0xedc34, 'rsb', 'r0, r0, r0, lsl #2', None),
    (0xedc38, 'add', 'r0, r2, r0, lsl #3', None),
    (0xedc3c, 'mov', 'r2, #0x18', None),
    (0xedc40, 'bl', '#0x18dbb0', None),
    (0xedc44, 'ldr', 'r0, [pc, #-0x2ec]', 0xc14c9472),
    (0xedc48, 'ldrb', 'r1, [r0]', None),
    (0xedc4c, 'bl', '#0xee058', None),
    (0xee058, 'add', 'r1, r1, #1', None),
    (0xee05c, 'strb', 'r1, [r0]', None),
    (0xedc50, 'ldrsh', 'r5, [sp, #0x18]', None),
    # Counter and history initialization / resets.
    (0xed430, 'bl', '#0xde9c', None),
    (0xde9c, 'mov', 'r0, #0', None),
    (0xed468, 'ldr', 'r1, [pc, #0x4f0]', 0xc14c9472),
    (0xed46c, 'strb', 'r0, [r1]', None),
    (0xed470, 'ldr', 'r0, [pc, #0x4ec]', 0xc142142c),
    (0xed474, 'mov', 'r1, #0x78', None),
    (0xed478, 'bl', '#0x18df70', None),
    (0xed7e8, 'ldr', 'r1, [pc, #0x170]', 0xc14c9472),
    (0xed7ec, 'bl', '#0xf6e3c', None),
    (0xf6e3c, 'mov', 'r0, #0', None),
    (0xf6e40, 'strb', 'r0, [r1]', None),
    (0xed7f0, 'ldr', 'r0, [pc, #0x16c]', 0xc142142c),
    (0xed7f4, 'mov', 'r1, #0x78', None),
    (0xed7f8, 'bl', '#0x18df70', None),
    (0xedbdc, 'cmn', 'r0, #0x32', None),
    (0xedbe0, 'ldreq', 'r1, [pc, #-0x288]', 0xc14c9472),
    (0xedbe4, 'bl', '#0x1b6d0', None),
    (0x1b6d0, 'moveq', 'r0, #0', None),
    (0x1b6d4, 'strbeq', 'r0, [r1]', None),
    (0xedbe8, 'ldreq', 'r0, [pc, #-0x28c]', 0xc142142c),
    (0xedbec, 'moveq', 'r1, #0x78', None),
    (0xedbf0, 'bleq', '#0x18df70', None),
    # Independent history reader begins at base−24 and indexes from count.
    (0xed818, 'ldr', 'r1, [pc, #0x140]', 0xc14c9472),
    (0xed820, 'ldrb', 'r0, [r1]', None),
    (0xed830, 'ldr', 'r2, [pc, #0x160]', 0xc1421414),
    (0xed834, 'rsb', 'r1, r1, r1, lsl #2', None),
    (0xed838, 'lsl', 'r1, r1, #3', None),
    (0xed858, 'mov', 'r0, sp', None),
    (0xed860, 'bl', '#0x18dbb0', None),
]
verified = [check(*x) for x in checks]
assert 0xc142160c - 0xc142142c == 20*24
assert 0xc142142c - 0xc1421414 == 24

def exact_literal_xrefs(target):
    blob = im.blobs['text']
    needle = struct.pack('<I', target)
    literals = []
    off = 0
    while True:
        found = blob.find(needle, off)
        if found < 0:
            break
        literals.append(found + 0x2000)
        off = found + 1
    result = []
    for literal in literals:
        first = max(0x2000, literal-0x1000) & ~3
        for ins in im.disasm(first, (literal+0x1004) & ~3):
            if ins.get('literal', {}).get('vma') == f'0x{literal:08x}' and ins['mnemonic'].startswith('ldr'):
                result.append(ins)
    return {'literal_addresses': [f'0x{x:08x}' for x in literals], 'readers': result}

xrefs = {f'0x{addr:08x}': exact_literal_xrefs(addr)
         for addr in (0xc142142c, 0xc14c9472, 0xc1421414)}
assert len(xrefs['0xc142142c']['readers']) == 4
assert len(xrefs['0xc14c9472']['readers']) == 6

windows = {
    'memcpy_direction': (0x18dbb0, 0x18dc70),
    'history_write_and_increment': (0xedc18, 0xedc58),
    'init': (0xed428, 0xed47c),
    'enqueue_and_reset': (0xed758, 0xed80c),
    'history_reader': (0xed80c, 0xed890),
    'conditional_reset': (0xedbd4, 0xedbf4),
    'counter_increment': (0xee058, 0xee064),
    'reset_helpers': (0xf6e3c, 0xf6e48),
}
result = {
    'scope': 'direct copy direction, local counter and literal xrefs; computed aliases not exhausted',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'verified_anchors': verified,
    'history_start': '0xc142142c',
    'next_known_object': '0xc142160c',
    'slot_count_from_range_and_gate': 20,
    'slot_bytes': 24,
    'exact_literal_xrefs': xrefs,
    'windows': {name: im.disasm(*span) for name, span in windows.items()},
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(result, indent=2) + '\n')
print('anchors', len(verified), 'history_slots', result['slot_count_from_range_and_gate'])
