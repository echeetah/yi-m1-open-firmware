#!/usr/bin/env python3
"""Verify a bounded lower-stack event 0x1005 constructor and callback dispatch."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1dd254: ('bl', '#0x1dd748'),
    0x1dd6a4: ('cmp', 'r4, #0xd2'),
    0x1dd6b0: ('cmp', 'r4, #0x12'),
    0x1dd73c: ('blls', '#0x1dd748'),
    0x1dd748: ('push', '{r4, r5, r6, r7, r8, sl, fp, lr}'),
    0x1dd75c: ('ldr', 'r7, [sp, #0x278]'),
    0x1dd764: ('mov', 'sl, r1'),
    0x1dd848: ('ldrbne', 'r1, [r4, #3]'),
    0x1dd850: ('bne', '#0x1dda70'),
    0x1dd860: ('ldrb', 'r1, [r4, #3]'),
    0x1dd868: ('cmp', 'r1, #0x10'),
    0x1dd878: ('ldrh', 'r0, [r0, r1]'),
    0x1dd87c: ('add', 'pc, pc, r0, lsl #2'),
    0x1dda58: ('ldr', 'r1, [r7, #0x14]'),
    0x1dda6c: ('beq', '#0x1dde68'),
    0x1dda80: ('stm', 'sp, {r0, r1, r4, r7, ip}'),
    0x1dda88: ('mov', 'r2, sl'),
    0x1dda94: ('bl', '#0x1dde74'),
    0x1dde74: ('push', '{r4, r5, r6, r7, sl, fp, lr}'),
    0x1dde78: ('mov', 'r7, r2'),
    0x1dde88: ('ldr', 'sl, [sp, #0x28]'),
    0x1dde90: ('ldr', 'r0, [pc, #0x190]'),
    0x1dde98: ('str', 'r0, [r5]'),
    0x1dded0: ('cmp', 'r7, #0x12'),
    0x1dded4: ('cmpne', 'r7, #0x18'),
    0x1ddf08: ('ldr', 'r0, [sl, #0x14]'),
    0x1ddf0c: ('ldr', 'r2, [r0, #0xc]'),
    0x1ddf10: ('ldr', 'r0, [r0, #8]'),
    0x1ddf14: ('mov', 'r1, r5'),
    0x1ddf18: ('blx', 'r2'),
    0x1ddf7c: ('ldr', 'r0, [sl, #0x14]'),
    0x1ddf8c: ('blx', 'r2'),
    0x1f2374: ('ldr', 'r0, [pc, #0x80]'),
    0x1f237c: ('str', 'r0, [r4, #0xc]'),
    0x1d7e14: ('bl', '#0x1f0b58'),
    0x1d7e6c: ('bl', '#0x1f09a8'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    checked = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    vals = [struct.unpack('<H', im.read(0x1dd880+2*i, 2))[0] for i in range(17)]
    assert 0x1dd884 + 4*vals[8] == 0x1dda58
    assert im.disasm(0x1dde90, 0x1dde94)[0]['literal']['u32'] == '0x00001005'
    assert im.disasm(0x1f2374, 0x1f2378)[0]['literal']['u32'] == '0x001f1b4c'
    result = {
        'scope': 'Conditional lower-stack event 0x1005 construction for one switch path, callback shape and registration; runtime callback identity, UUID mapping, and physical execution not established',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'switch': im.span(0x1dd880, 34) | {
            'halfwords': [f'0x{x:04x}' for x in vals],
            'targets': [f'0x{0x1dd884+4*x:08x}' for x in vals],
        },
        'windows': {
            'caller_0x18': im.disasm(0x1dd234, 0x1dd258),
            'caller_0x12': im.disasm(0x1dd684, 0x1dd6d4)+im.disasm(0x1dd718, 0x1dd744),
            'switch_entry': im.disasm(0x1dd748, 0x1dd7cc)+im.disasm(0x1dd838, 0x1dd880),
            'case8': im.disasm(0x1dda58, 0x1dda9c),
            'event_constructor': im.disasm(0x1dde74, 0x1ddf20)+im.disasm(0x1ddf60, 0x1ddf98),
            'candidate_registration': im.disasm(0x1d7dec, 0x1d7e38)+im.disasm(0x1d7e64, 0x1d7e90)+im.disasm(0x1f2360, 0x1f239c),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'checked {len(checked)} opcodes and 17 switch entries')


if __name__ == '__main__':
    main()
