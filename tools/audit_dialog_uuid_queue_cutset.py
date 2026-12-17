#!/usr/bin/env python3
"""Byte-check the first async stage of 12-UUID application registration."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x163c3c: ('ldr', 'r0, [pc, #0x27c]'),
    0x163c40: ('mov', 'r2, #0xc'),
    0x163c44: ('str', 'r0, [sp]'),
    0x163c48: ('ldr', 'r3, [pc, #0x274]'),
    0x163c4c: ('add', 'r0, sp, #0x14'),
    0x163c50: ('stm', 'r0, {r1, r2, r3}'),
    0x163c54: ('mov', 'r0, sp'),
    0x163c58: ('bl', '#0x26eb4'),
    0x26eb8: ('movs', 'r1, r0'),
    0x26ebc: ('ldrne', 'r0, [pc, #0x698]'),
    0x26ec0: ('movne', 'r2, #0x20'),
    0x26ec4: ('b', '#0x26e74'),
    0x26e74: ('blne', '#0x26c94'),
    0x26cd4: ('ldr', 'r2, [pc, #0xcc]'),
    0x26ce4: ('bl', '#0x126d88'),
    0x28188: ('push', '{r0, r4, lr}'),
    0x2818c: ('movs', 'r4, r0'),
    0x28194: ('mov', 'r1, r4'),
    0x28198: ('ldr', 'r0, [pc, #-0x74]'),
    0x2819c: ('mov', 'r2, #0x20'),
    0x281a0: ('bl', '#0x18dbb0'),
    0x281a4: ('b', '#0x24124'),
}


def literal_occurrences(im, value):
    needle = struct.pack('<I', value)
    return [im.span(BASES[name]+i, 4) for name, blob in im.blobs.items()
            for i in range(0, len(blob)-3, 4) if blob[i:i+4] == needle]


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
    literals = {f'0x{x:08x}': literal_occurrences(im, x)
                for x in (0xc09c3828, 0x163be8, 0x28188,
                          0xc14e1258, 0xc1413b54, 0xc1569128)}
    assert [r['vma'] for r in literals['0xc09c3828']] == ['0x00163ec4']
    assert [r['vma'] for r in literals['0x00163be8']] == ['0x00163ec0']
    assert [r['vma'] for r in literals['0xc1413b54']] == ['0x0002812c']
    assert [r['vma'] for r in literals['0xc1569128']] == ['0x001f1e58']
    assert im.disasm(0x163c3c, 0x163c40)[0]['literal']['u32'] == '0x00163be8'
    assert im.disasm(0x163c48, 0x163c4c)[0]['literal']['u32'] == '0xc09c3828'
    assert im.disasm(0x26ebc, 0x26ec0)[0]['literal']['u32'] == '0x00028188'
    assert im.disasm(0x26cd4, 0x26cd8)[0]['literal']['u32'] == '0xc14e1258'
    assert im.disasm(0x28198, 0x2819c)[0]['literal']['u32'] == '0xc1413b54'
    result = {
        'scope': 'One async 12-UUID descriptor registration stage and exact aligned pointer occurrences only; no claim of full consumption or external characteristic mapping',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'aligned_exact_pointer_occurrences': literals,
        'windows': {
            'producer': im.disasm(0x163c00, 0x163c5c),
            'wrapper': im.disasm(0x26eb4, 0x26ec8),
            'queue_send': im.disasm(0x26c94, 0x26cf8),
            'copy_callback': im.disasm(0x28188, 0x281a8),
            'gatt_context_selector': im.disasm(0x1f1944, 0x1f19a8),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'checked {len(checked)} opcodes and exact aligned pointer census')


if __name__ == '__main__':
    main()
