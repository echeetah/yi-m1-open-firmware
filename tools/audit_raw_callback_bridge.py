#!/usr/bin/env python3
"""Bounded static audit of known raw-dispatch callbacks and GUI bridge limits."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: audit_raw_callback_bridge.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()

def row(a): return im.disasm(a, a+4)[0]
def check(a, mnemonic, operands=None, literal=None):
    ins = row(a)
    assert ins['mnemonic'] == mnemonic, (hex(a), ins)
    if operands is not None:
        assert ins['operands'] == operands, (hex(a), ins)
    if literal is not None:
        assert ins['literal']['u32'] == f'0x{literal:08x}', (hex(a), ins)
    return ins

anchors = [
    (0x1ecdc, 'ldr', 'r1, [pc, #0x150]', 0xc140f3fc),
    (0x1ece4, 'add', 'r1, r1, r0, lsl #4', None),
    (0x1ece8, 'bl', '#0x1eef8', None),
    (0x1ecf0, 'mov', 'r0, r6', None),
    (0x1ecf4, 'blx', 'r2', None),
    (0x1eef8, 'ldr', 'r2, [r1, #8]', None),
    (0x57240, 'b', '#0xf880', None),
    (0x57e20, 'b', '#0xf880', None),
    (0xf880, 'mov', 'r0, #0', None),
    (0xf884, 'bx', 'lr', None),
    (0x58540, 'b', '#0x1eb20', None),
    (0xb2118, 'b', '#0x1eb20', None),
    (0x1eb28, 'mov', 'r0, #0', None),
    (0x1ebe4, 'bxne', 'lr', None),
    (0x1ebe8, 'b', '#0x26520', None),
    (0x1ebec, 'b', '#0x55a8', None),
    (0x26520, 'mov', 'r0, #2', None),
    (0x55a8, 'mov', 'r0, #1', None),
    (0x6ee20, 'ldr', 'r2, [pc, #0x190]', 0x6eccc),
    (0x6ee2c, 'stmib', 'sp, {r1, r2}', None),
    (0x6eccc, 'push', '{r4, lr}', None),
    (0x6ecd0, 'ldr', 'r3, [pc, #0x2d4]', 0xc401),
    (0x6ed5c, 'bl', '#0x1eb20', None),
    (0x6ed80, 'bl', '#0x6eb44', None),
    (0x6ee04, 'b', '#0xe2e8', None),
    (0xe2e8, 'mov', 'r0, r4', None),
]
verified = [check(*a) for a in anchors]

filter_body = im.disasm(0x1eb20, 0x1ebf0)
assert not [r for r in filter_body if r['mnemonic'] in ('bl', 'blx')]
assert not [r for r in filter_body if r['mnemonic'].startswith(('str', 'stm'))]
complex_body = im.disasm(0x6eccc, 0x6ee08)
complex_calls = [r for r in complex_body if r['mnemonic'] in ('bl', 'blx')]
assert [r['vma'] for r in complex_calls][:2] == ['0x0006ed5c', '0x0006ed80']
assert len(complex_calls) == 11

targets = [0x1eb20, 0x6eb44, 0x32364c, 0x3224d0, 0x253b4, 0x14e3ac]
branches = im.branch_candidates(targets)
assert [r['vma'] for r in branches['0x0006eb44']] == ['0x0006ed80']
assert [r['vma'] for r in branches['0x0032364c']] == ['0x0032388c']
assert [r['vma'] for r in branches['0x000253b4']] == ['0x000ed928']
assert [r['vma'] for r in branches['0x0014e3ac']] == ['0x00025328']
callback_ranges = [(0x1eb20, 0x1ebf0), (0x6eccc, 0x6ee08)]
known_producer_targets = [0x32364c, 0x3224d0, 0x253b4, 0x14e3ac]
direct_bridge_calls = []
for target in known_producer_targets:
    for hit in branches[f'0x{target:08x}']:
        addr = int(hit['vma'], 16)
        if any(lo <= addr < hi for lo, hi in callback_ranges):
            direct_bridge_calls.append(hit)
assert not direct_bridge_calls

windows = {
    'dispatcher': (0x1ecb0, 0x1ed10),
    'callback_zero_a': (0x57240, 0x57248),
    'callback_zero_b': (0x57e20, 0x57e28),
    'callback_filter_a': (0x58540, 0x58548),
    'callback_filter_b': (0xb2118, 0xb2120),
    'zero_return': (0xf880, 0xf888),
    'filter_full': (0x1eb20, 0x1ebf0),
    'filter_returns': (0x55a8, 0x55b0),
    'filter_return_two': (0x26520, 0x26528),
    'complex_callback': (0x6eccc, 0x6ee08),
    'complex_callback_registration': (0x6ee10, 0x6ee38),
    'complex_callee': (0x6eb44, 0x6eccc),
}
result = {
    'scope': 'five proven direct callback preparations and local bodies; active RAM slots and transitive side effects unknown',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'verified_anchors': verified,
    'filter_has_direct_call_or_store': False,
    'complex_direct_calls': complex_calls,
    'branch_candidates': branches,
    'direct_calls_from_callback_bodies_to_known_producers': direct_bridge_calls,
    'windows': {name: im.disasm(*span) for name, span in windows.items()},
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(result, indent=2) + '\n')
print('anchors', len(verified), 'complex_calls', len(complex_calls), 'direct_bridge_calls', len(direct_bridge_calls))
