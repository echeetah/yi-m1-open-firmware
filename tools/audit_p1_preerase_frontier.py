#!/usr/bin/env python3
"""Read-only byte anchors for the post-verifier PTBL pre-erase frontier."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: audit_p1_preerase_frontier.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()  # length/SHA-checks all canonical sections

groups = {
    'wrapper': [0x10ff8c, 0x110008, 0x10f794, 0x10f7a8,
                0x235c14, 0x235c18, 0x235c1c, 0x235c20,
                0x235c24, 0x235c28, 0x235c38, 0x235c3c],
    'dispatch_and_early_erase': [0x9c18, 0x9608, 0x8370,
                                  0xae78, 0xae7c, 0xae80, 0xae9c,
                                  0xa650, 0xa7e4, 0x6cbc, 0x6cc4,
                                  0x6ccc, 0x6cf4, 0x6cfc],
    'earlier_read_and_opaque_calls': [0x6824, 0x6828, 0x682c,
                                      0x6844, 0x6848, 0x6850,
                                      0x6734, 0x63d8, 0x5f9c, 0x5fa0],
    'resident_ptbl_origin': [0x2358f4, 0x2358f8, 0x2358fc,
                             0x235900, 0x235904, 0x235908,
                             0x23590c, 0x235910, 0x235914,
                             0x235918, 0x23592c],
}
rows = {name: [im.disasm(a, a+4)[0] for a in addrs]
        for name, addrs in groups.items()}

def at(a):
    return im.disasm(a, a+4)[0]

assert at(0x10ff8c)['operands'] == '#0x10f940'
assert at(0x110008)['operands'] == '#0x10f838'
assert at(0x235c24)['operands'] == '#0x9c00'
assert at(0x9608)['operands'] == '#0x8360'
assert at(0x8370)['operands'] == '#0xae70'
assert at(0xae9c)['operands'] == '#0xa5e4'
assert at(0xa7e4)['operands'] == '#0x6c5c'
assert at(0x6cc4)['literal']['u32'] == '0x21801000'
assert at(0x6ccc)['operands'] == 'r0, [r4, #0x10]'
assert at(0x6cfc)['operands'] == 'r0, [r4, #0x18]'
assert at(0x6824)['literal']['u32'] == '0x21801010'
assert at(0x6848)['literal']['u32'] == '0x21801018'
assert at(0x63d8)['operands'] == '#0x5f34'
assert at(0x5fa0)['operands'] == '#0x233fdc'
assert at(0x235900)['literal']['u32'] == '0xc1574840'
assert at(0x235910)['operands'] == '#0x9c00'
assert at(0x23592c)['operands'] == '#0x23496c'

obj = {
    'scope': 'SHA-verified static byte anchors; no firmware/device execution',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'tool_sha256': sha(Path(__file__).read_bytes()),
    'groups': rows,
    'boundary': {
        'wrapper_before_ptbl_driver_call': '0x00235c24',
        'conditional_erase_mmio_store_not_executed': '0x00006ccc',
        'unknowns': ['runtime c14dfe60', 'resident PTBL', 'BBT',
                     'NAND probe result', 'nested 0x233fdc effects'],
    },
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, indent=2)+'\n')
print(sum(map(len, groups.values())), 'SHA-verified instruction anchors')
