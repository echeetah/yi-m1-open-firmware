#!/usr/bin/env python3
"""Read-only saved-table and local GUI queue bridge audit for 0x25efc."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x25efc: ('push', '{r4, r5, r6, lr}'),
    0x25f08: ('bl', '#0xf6c50'),
    0xf6c50: ('mov', 'r0, sp'),
    0xf6c54: ('mov', 'r5, r1'),
    0x25f0c: ('bl', '#0x150b5c'),
    0x150b60: ('mov', 'r1, #7'),
    0x150b64: ('bl', '#0x18df70'),
    0x25f10: ('ldr', 'r4, [pc, #0x750]'),
    0x25f18: ('bl', '#0x33f78'),
    0x33f78: ('cmp', 'r0, #1'),
    0x33f7c: ('moveq', 'r0, #0'),
    0x25f1c: ('streq', 'r0, [sp]'),
    0x25f80: ('add', 'r4, r4, #0x10'),
    0x25f84: ('ldr', 'r1, [r4, #4]'),
    0x25f88: ('cmn', 'r1, #1'),
    0x25fb0: ('ldr', 'r0, [r4, #4]'),
    0x25fb4: ('ldr', 'r1, [r4, #0xc]'),
    0x25fb8: ('str', 'r0, [sp]'),
    0x25fc0: ('blxne', 'r1'),
    0x25fc4: ('mov', 'r2, #0x1c'),
    0x25fc8: ('bl', '#0x32242c'),
    0x32242c: ('mov', 'r1, sp'),
    0x322430: ('mov', 'r0, r6'),
    0x25fcc: ('bl', '#0x18dbb0'),
    0x26024: ('ldr', 'r4, [pc, #-0x490]'),
    0x26060: ('ldr', 'r5, [r4]'),
    0x26084: ('bl', '#0x126d88'),
    0x260c4: ('bl', '#0x25efc'),
    0x260c8: ('ldr', 'r0, [sp, #0xb8]'),
    0x260cc: ('cmp', 'r0, #0'),
    0x260d0: ('beq', '#0x261d4'),
    0x260e8: ('add', 'r1, sp, #0xb8'),
    0x260ec: ('ldr', 'r0, [r4, #4]'),
    0x260f0: ('mov', 'r2, #0x1c'),
    0x260f4: ('bl', '#0x126d88'),
    0x2618c: ('ldr', 'r0, [pc, #-0x5e4]'),
    0x26190: ('str', 'r0, [sp, #4]'),
    0x261ac: ('ldr', 'r0, [r4, #4]'),
    0x261b4: ('bl', '#0x126d88'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, value in ((0x25f10, 0xc09b08bc), (0x26024, 0xc14e1244),
                      (0x2618c, 0x800e11)):
        assert image.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    rows = []
    for index in range(128):
        address = 0xc09b08bc + 16 * index
        key, code, guard, callback = struct.unpack('<4I', image.read(address, 16))
        rows.append({'index': index, 'address': f'0x{address:08x}',
                     'bytes_hex': image.read(address, 16).hex(),
                     'key': f'0x{key:08x}', 'code': f'0x{code:08x}',
                     'guard': f'0x{guard:08x}', 'callback': f'0x{callback:08x}'})
        if code == 0xffffffff:
            break
    assert len(rows) == 63 and rows[-1]['code'] == '0xffffffff'
    assert all(int(r['code'], 16) != 0x62 for r in rows[:-1])
    assert all(int(r['code'], 16) & 0xff != 0x62 for r in rows[:-1])
    assert sum(int(r['callback'], 16) != 0 for r in rows[:-1]) == 18
    assert sum(int(r['guard'], 16) != 0 for r in rows[:-1]) == 11
    result = {
        'scope': 'Saved 62-row switch for 0x25efc, its local copy into 0x260f4 GUI queue sender',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'table_rows': rows,
        'gui_queue_slot': '0xc14e1248 = 0xc14e1244+4',
        'other_queue_slot': '0xc14e1244 at 0x26084',
        'limitations': [
            'The switch is in writable .data; live table contents may differ.',
            'Indirect guard/callback calls and alias writes could change stack word or buffer.',
            'Copying a saved non-0x62 code into the GUI queue does not prove delivery or final callback code.',
            'Indirect senders and other direct enqueue callsites remain outside this audit.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)-1} active rows plus sentinel; {len(anchors)} anchors; no saved code 0x62')


if __name__ == '__main__':
    main()
