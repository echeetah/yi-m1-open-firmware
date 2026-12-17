#!/usr/bin/env python3
"""Verify the conditional lower ATT node -> registered GATT callback join."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1d3d08: ('ldr', 'r5, [pc, #0x210]'),
    0x1d3d38: ('add', 'r0, r5, #0x28'),
    0x1d3d40: ('str', 'r0, [r5, #0x28]'),
    0x1f1a78: ('add', 'r4, r0, #0x3c'),
    0x1f1a7c: ('ldr', 'r5, [r0, #0xc]'),
    0x1f1a94: ('cmp', 'r6, #0'),
    0x1f1aa4: ('mov', 'r0, r5'),
    0x1f1aa8: ('bl', '#0x1d97f8'),
    0x1f1ab0: ('ldr', 'r1, [pc, #0x3a8]'),
    0x1f1ab4: ('mov', 'r0, r5'),
    0x1f1ab8: ('bl', '#0x1d7ed8'),
    0x1d97fc: ('movs', 'r5, r0'),
    0x1d980c: ('ldr', 'r0, [pc, #0xe8]'),
    0x1d9824: ('mov', 'r1, r5'),
    0x1d982c: ('add', 'r0, r0, #0x28'),
    0x1d9830: ('bl', '#0x1f0b58'),
    0x1d7edc: ('mov', 'r5, r0'),
    0x1d7ee0: ('mov', 'r6, r1'),
    0x1d7efc: ('ldr', 'r4, [r5, #0x14]'),
    0x1d7f00: ('str', 'r6, [r5, #0x14]'),
    0x1dd614: ('ldrne', 'r3, [pc, #0x1f4]'),
    0x1dd618: ('ldrne', 'r2, [r3]'),
    0x1dd624: ('ldrb', 'ip, [r2, #0x12]'),
    0x1dd650: ('add', 'r0, r0, r3, lsl #3'),
    0x1dd668: ('strne', 'r2, [r1]'),
    0x1dd2c8: ('add', 'r1, sp, #0x14'),
    0x1dd2cc: ('bl', '#0x1dd610'),
    0x1dd238: ('ldr', 'r2, [sp, #0x14]'),
    0x1dd240: ('stmib', 'sp, {r0, r2, sl, ip}'),
    0x1dd250: ('mov', 'r1, #0x18'),
    0x1dd254: ('bl', '#0x1dd748'),
    0x1dd75c: ('ldr', 'r7, [sp, #0x278]'),
    0x1dda58: ('ldr', 'r1, [r7, #0x14]'),
    0x1dda80: ('stm', 'sp, {r0, r1, r4, r7, ip}'),
    0x1dda94: ('bl', '#0x1dde74'),
    0x1dde88: ('ldr', 'sl, [sp, #0x28]'),
    0x1dde98: ('str', 'r0, [r5]'),
    0x1ddf08: ('ldr', 'r0, [sl, #0x14]'),
    0x1ddf0c: ('ldr', 'r2, [r0, #0xc]'),
    0x1ddf10: ('ldr', 'r0, [r0, #8]'),
    0x1ddf14: ('mov', 'r1, r5'),
    0x1ddf18: ('blx', 'r2'),
    0x1f2374: ('ldr', 'r0, [pc, #0x80]'),
    0x1f2378: ('str', 'r4, [r4, #8]'),
    0x1f237c: ('str', 'r0, [r4, #0xc]'),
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
    assert im.disasm(0x1d3d08, 0x1d3d0c)[0]['literal']['u32'] == '0xc14545ac'
    assert im.disasm(0x1d980c, 0x1d9810)[0]['literal']['u32'] == '0xc14545ac'
    assert im.disasm(0x1dd614, 0x1dd618)[0]['literal']['u32'] == '0xc14545d4'
    assert im.disasm(0x1f1ab0, 0x1f1ab4)[0]['literal']['u32'] == '0xc1568dcc'
    assert im.disasm(0x1f2374, 0x1f2378)[0]['literal']['u32'] == '0x001f1b4c'
    assert im.disasm(0x1dde90, 0x1dde94)[0]['literal']['u32'] == '0x00001005'
    result = {
        'scope': 'Conditional same-node join from saved GATT node registration through list lookup to event 0x1005 callback; no external UUID/handle/runtime-state conclusion',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'windows': {
            'list_initialization': im.disasm(0x1d3d04, 0x1d3d58),
            'node_registration': im.disasm(0x1f1a50, 0x1f1aec)+im.disasm(0x1d97f8, 0x1d987c),
            'callback_field_writer': im.disasm(0x1d7ed8, 0x1d7f10),
            'node_lookup': im.disasm(0x1dd610, 0x1dd684),
            'node_carrier': im.disasm(0x1dd2b8, 0x1dd2f4)+im.disasm(0x1dd234, 0x1dd258),
            'node_to_event_dispatch': im.disasm(0x1dd748, 0x1dd768)+im.disasm(0x1dda58, 0x1dda9c)+im.disasm(0x1dde74, 0x1dde9c)+im.disasm(0x1ddf08, 0x1ddf1c),
            'gatt_callback_registration': im.disasm(0x1f2360, 0x1f239c),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'checked {len(checked)} opcodes and six exact literals')


if __name__ == '__main__':
    main()
