#!/usr/bin/env python3
"""Check both handle-lookup exits of the saved 0x1005 GATT callback."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1f1f78: ('mov', 'r1, #0'),
    0x1f1f7c: ('str', 'r1, [sp, #0xc]'),
    0x1f1f94: ('add', 'r3, sp, #0xc'),
    0x1f1fa4: ('bl', '#0x1f19b8'),
    0x1f1fac: ('beq', '#0x1f2298'),
    0x1f19cc: ('cmp', 'r3, #0'),
    0x1f19d0: ('movne', 'r0, #0'),
    0x1f19d4: ('strne', 'r0, [r3]'),
    0x1f19e0: ('ldrh', 'r6, [r6, #0xc]'),
    0x1f19e4: ('cmp', 'r6, r2'),
    0x1f19e8: ('popeq', '{r4, r5, r6, pc}'),
    0x1f19ec: ('ldrh', 'r6, [r0, #0x22]'),
    0x1f19f0: ('cmp', 'r6, r2'),
    0x1f19fc: ('cmp', 'r3, #0'),
    0x1f1a00: ('movne', 'r1, #1'),
    0x1f1a04: ('strne', 'r1, [r3]'),
    0x1f1a08: ('popne', '{r4, r5, r6, pc}'),
    0x1f1fcc: ('ldr', 'r0, [sp, #0xc]'),
    0x1f1fd4: ('cmp', 'r0, #0'),
    0x1f1fd8: ('bne', '#0x1f201c'),
    0x1f2000: ('ldr', 'r1, [pc, #0x3a8]'),
    0x1f2008: ('strh', 'r1, [r0]'),
    0x1f201c: ('ldr', 'r8, [r5, #0x1c]'),
    0x1f2048: ('mov', 'r3, sl'),
    0x1f204c: ('bl', '#0x1f19b8'),
    0x1f2088: ('ldr', 'r1, [pc, #0x324]'),
    0x1f20f0: ('ldr', 'r1, [pc, #0x2c0]'),
    0x1f2190: ('ldrh', 'r1, [sp, #0x12]'),
    0x1f2198: ('strh', 'r1, [r0]'),
    0x1f21a8: ('cmp', 'fp, #0'),
    0x1f21ac: ('beq', '#0x1f2284'),
    0x1f2294: ('bl', '#0x19f718'),
}


def main():
    target = Path(sys.argv[1])
    if target.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    checked = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    for addr, value in ((0x1f2000, 0x2304), (0x1f2088, 0x2305),
                        (0x1f20f0, 0x2307)):
        assert int(im.disasm(addr, addr+4)[0]['literal']['u32'], 16) == value
    result = {
        'scope': 'Path-specific flag in GATT event 0x1005: secondary linked-handle match leaves flag 0 and selects ID 0x2304; direct record+0x22 match writes flag 1 and selects alternate processing. No external UUID mapping or live-state conclusion.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'windows': {
            'lookup_full': im.disasm(0x1f19b8, 0x1f1a50),
            'caller_and_flag_branch': im.disasm(0x1f1f70, 0x1f2020),
            'alternate_path': im.disasm(0x1f201c, 0x1f21b4),
            'alternate_emit': im.disasm(0x1f217c, 0x1f21b4),
            'common_emit': im.disasm(0x1f2284, 0x1f229c),
        },
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} opcode anchors and three ID literals')


if __name__ == '__main__':
    main()
