#!/usr/bin/env python3
"""Read-only A32 proof of the selected 0x6d160 -> 0x18b70 store guard."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x6ec30: ('bl', '#0x6d160'),
    0x6d160: ('push', '{r4, r5, r6, lr}'),
    0x6d164: ('mov', 'r4, #0'),
    0x6d168: ('bl', '#0x66578'),
    0x6d16c: ('bne', '#0x6d198'),
    0x66578: ('mov', 'r5, lr'),
    0x6657c: ('bl', '#0xe76c8'),
    0x66580: ('cmp', 'r0, #1'),
    0x66584: ('mov', 'pc, r5'),
    0xe76c8: ('mov', 'r2, #1'),
    0xe76d0: ('ldrb', 'r0, [r1, r2]'),
    0x6d170: ('bl', '#0x6d1c8'),
    0x6d178: ('bl', '#0xe8764'),
    0xe8764: ('ldr', 'r1, [pc, #-0x5dc]'),
    0xe8768: ('b', '#0x40268'),
    0x40268: ('ldr', 'r0, [r1, #4]'),
    0x4026c: ('bx', 'lr'),
    0x6d180: ('bl', '#0xf6e54'),
    0xf6e54: ('ldr', 'r1, [r2]'),
    0xf6e58: ('cmp', 'r1, r0'),
    0xf6e5c: ('mov', 'pc, lr'),
    0x6d198: ('ldr', 'r0, [pc, #0x358]'),
    0x6d1a0: ('bl', '#0x11b02c'),
    0x11b02c: ('mov', 'r1, #0'),
    0x11b030: ('mov', 'r0, r1'),
    0x11b034: ('mov', 'pc, lr'),
    0x6d1a4: ('bl', '#0xe866c'),
    0xe866c: ('ldr', 'r2, [pc, #0x91c]'),
    0xe8670: ('b', '#0x18b70'),
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0x18b78: ('ldr', 'r0, [r2]'),
    0x18b7c: ('bx', 'lr'),
    0x6d1ac: ('bl', '#0xe867c'),
    0xe867c: ('ldr', 'r1, [pc, #0x910]'),
    0xe8680: ('b', '#0xf10c'),
    0xf10c: ('ldr', 'r0, [r1]'),
    0xf110: ('bx', 'lr'),
    0x6d1c0: ('mov', 'r4, #1'),
    0x6d1c4: ('b', '#0x11b98'),
    0x11b98: ('mov', 'r0, r4'),
    0x11b9c: ('pop', '{r4, r5, r6, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    literals = {f'0x{pc:08x}': im.disasm(pc, pc+4)[0]['literal'] for pc in
                (0x6d198, 0xe76cc, 0xe866c, 0xe867c)}
    assert literals['0x000e76cc']['u32'] == '0xc140fb44'
    assert literals['0x000e866c']['u32'] == '0xc1513048'
    assert literals['0x000e867c']['u32'] == '0xc151304c'
    own_stores = [r for r in im.disasm(0x6d160, 0x6d1c8)
                  if r['mnemonic'].startswith(('str', 'stm', 'swp'))]
    assert not own_stores
    assert im.disasm(0x6d1a0, 0x6d1a8)[1]['operands'] == '#0xe866c'
    result = {
        'scope': '0x6ec30 -> 0x6d160, both direct branches, selected synchronous callees',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'literals': literals,
        'own_nonstack_stores': own_stores,
        'branch_model': {
            'flag_equal_1': '0x66580 Z=1 -> 0x6d16c bne not taken; 0x6d1c8/e8764/f6e54 read or compare; no external store',
            'flag_not_1': '0x66580 Z=0 -> 0x6d198; 0x11b02c returns r0=0, r1=0; 0xe866c reaches 0x18b70 cmp r0,#1 with Z=0, so streq at 0x18b74 is skipped; 0xe867c reads another word',
            'runtime_flag_source': 'u8[c140fb44+1]',
            'conditional_store_target': 'u32[c1513048]',
        },
        'limitations': [
            'The proof assumes normal returns and unchanged register transfer between the shown direct calls.',
            'It covers only 0x6d160 reached from the saved 0x6eb44 call site; other callers of 0xe866c may reach its store.',
            'Indirect asynchronous writes and changed runtime code/data are not excluded.',
            'No physical button or active callback was observed on a camera.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; 0x18b74 store guard false for this caller')


if __name__ == '__main__':
    main()
