#!/usr/bin/env python3
"""Read-only resolution of selector 8 after the nonzero aux24 branch."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3acb4: ('ldr', 'r5, [pc, #0x19c]'),
    0x3accc: ('bl', '#0x3f16c'),
    0x3acd0: ('str', 'r0, [r4, #0x1c]'),
    0x3acd4: ('str', 'r5, [r4, #0x10]'),
    0x3acd8: ('bl', '#0x3c3e8'),
    0x3acdc: ('bl', '#0x3c498'),
    0x3c498: ('mov', 'ip, lr'),
    0x3c49c: ('mov', 'r0, #0'),
    0x3c4a0: ('str', 'r0, [r4, #0x24]'),
    0x3ad10: ('ldr', 'r2, [r4, #0x24]'),
    0x3ad18: ('beq', '#0x3adc0'),
    0x3ad20: ('bl', '#0x5cfc8'),
    0x3ad24: ('bne', '#0x3adc0'),
    0x3ad54: ('bl', '#0x191a4c'),
    0x3ad58: ('popeq', '{r4, r5, r6, pc}'),
    0x3adac: ('ldr', 'r2, [r4, #0x10]'),
    0x3adb0: ('mov', 'r1, #2'),
    0x3adb4: ('mov', 'r0, #8'),
    0x3adb8: ('blx', 'r2'),
    0x3a500: ('push', '{r4, r5, r6, lr}'),
    0x3a504: ('bl', '#0x3a3e0'),
    0x3a508: ('bl', '#0x3c570'),
    0x3c570: ('mov', 'r6, r1'),
    0x3c574: ('cmp', 'r0, #0'),
    0x3a554: ('ldrh', 'r2, [r4, #0x20]'),
    0x3a55c: ('cmp', 'r5, r2'),
    0x3a570: ('ldr', 'r1, [r4, #0x1c]'),
    0x3a574: ('add', 'r1, r1, r5, lsl #3'),
    0x3a578: ('ldr', 'r1, [r1, #4]'),
    0x3a580: ('movne', 'r0, r6'),
    0x3a584: ('blxne', 'r1'),
    0x3f2b8: ('push', '{r4, r5, r6, lr}'),
    0x3f2c0: ('bl', '#0x163300'),
    0x3f2dc: ('bne', '#0x3f344'),
    0x3f2e4: ('bl', '#0x1a7e8'),
    0x3f344: ('b', '#0x11b98'),
    0x11b98: ('mov', 'r0, r4'),
    0x11b9c: ('pop', '{r4, r5, r6, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (pc, row, expected)
        rows.append(row)
    literals = {}
    for pc, value in {0x3acb4: 0x3a500, 0x3f16c: 0x52a444}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    base = 0x52a444
    table = []
    for index in range(64):
        code = image.u32(base + 8 * index)
        callback = image.u32(base + 8 * index + 4)
        table.append({'index': index, 'vma': f'0x{base+8*index:08x}',
                      'code': f'0x{code:08x}', 'callback': f'0x{callback:08x}',
                      'bytes_hex': image.read(base + 8*index, 8).hex()})
        if code == 0xffff:
            break
    assert len(table) == 28 and [int(x['code'], 16) for x in table[:-1]] == list(range(27))
    assert int(table[8]['callback'], 16) == 0x3f2b8
    callback_window = image.disasm(0x3f2b8, 0x3f348)
    direct_calls = [r for r in callback_window if r['mnemonic'] == 'bl']
    assert any(r['operands'] == '#0x163300' for r in direct_calls)
    assert any(r['operands'] == '#0x1a7e8' for r in direct_calls)
    result = {
        'scope': 'Preserved initialized-table resolution of 0x3adb8 only; same-invocation initialization resets aux24 to zero',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals, 'table': table,
        'selected_index': 8, 'selected_callback': '0x0003f2b8',
        'same_invocation_init_reset': '0x3acdc -> 0x3c498 -> 0x3c4a0 writes zero to aux24 before 0x3ad10',
        'selected_callback_window': callback_window,
        'direct_calls_in_callback_window': direct_calls,
        'limitations': [
            'Runtime table pointer/count/function slot can be replaced or changed by concurrent code.',
            '0x3ad18/24 and 0x3ad58 can bypass 0x3adb8; normal returns and intermediate state are assumed.',
            'If 0x3aca4 initializes the table in the same uninterrupted invocation, aux24 is zero at its reader absent another writer/interleaving.',
            'Direct nested calls of 0x3f2b8 are not transitively classified here.',
            'No GUI event, screen 0x1d00, or hardware key is demonstrated.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; selector 8 -> 0x3f2b8; {len(direct_calls)} direct calls in callback window')


if __name__ == '__main__':
    main()
