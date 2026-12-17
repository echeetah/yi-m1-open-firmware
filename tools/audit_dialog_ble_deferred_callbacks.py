#!/usr/bin/env python3
"""Read-only A32 audit of the two-queue transport for BLE state callbacks."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x15006c: ('ldr', 'r1, [r0]'),
    0x150070: ('ldr', 'r2, [pc, #0x270]'),
    0x150074: ('subs', 'r1, r1, r2'),
    0x15007c: ('subs', 'r1, r1, #1'),
    0x150084: ('ldr', 'r2, [pc, #0x260]'),
    0x150088: ('cmp', 'r1, r2'),
    0x15008c: ('bne', '#0x150818'),
    0x1500fc: ('ldr', 'r5, [r0, #4]'),
    0x150104: ('bl', '#0xe948'),
    0x150108: ('cmp', 'r0, #7'),
    0x150110: ('add', 'r1, pc, #4'),
    0x150114: ('bl', '#0x3bfe18'),
    0x150118: ('add', 'pc, pc, r1, lsl #2'),
    0x15014c: ('mov', 'r1, #0'),
    0x150168: ('bl', '#0x163d54'),
    0xe94c: ('ldr', 'r0, [r5]'),
    0x3bfe18: ('lsl', 'r0, r0, #1'),
    0x3bfe1c: ('ldrh', 'r1, [r1, r0]'),
    0x163ce4: ('ldr', 'r0, [pc, #0x1fc]'),
    0x163ce8: ('str', 'r0, [sp, #0x14]'),
    0x163d2c: ('bl', '#0x26e64'),
    0x163d60: ('ldr', 'r0, [pc, #0x190]'),
    0x163d64: ('bl', '#0x3b4590'),
    0x163d68: ('bl', '#0x26e90'),
    0x3b4590: ('str', 'r0, [sp]'),
    0x3b4594: ('mov', 'r0, sp'),
    0x26e68: ('movs', 'r1, r0'),
    0x26e6c: ('ldrne', 'r0, [pc, #0x6d8]'),
    0x26e70: ('movne', 'r2, #0x30'),
    0x26e74: ('blne', '#0x26c94'),
    0x26e94: ('movs', 'r1, r0'),
    0x26e98: ('ldrne', 'r0, [pc, #0x6b4]'),
    0x26e9c: ('b', '#0x26e88'),
    0x26e88: ('movne', 'r2, #4'),
    0x26ca8: ('mov', 'r3, #0x15'),
    0x26cac: ('str', 'r3, [sp]'),
    0x26cb0: ('str', 'r0, [sp, #0x208]'),
    0x26cb8: ('add', 'r0, r4, #4'),
    0x26cbc: ('bl', '#0x18dbb0'),
    0x26cd4: ('ldr', 'r2, [pc, #0xcc]'),
    0x26ce0: ('mov', 'r2, #0x20c'),
    0x26ce4: ('bl', '#0x126d88'),
    0x26a90: ('ldr', 'r2, [pc, #0x310]'),
    0x26a9c: ('bl', '#0x126e08'),
    0x26aa0: ('cmp', 'r0, #0'),
    0x26aa8: ('ldr', 'r0, [sp]'),
    0x26aac: ('sub', 'r1, r0, #0x15'),
    0x26ab0: ('cmp', 'r1, #1'),
    0x26ab8: ('ldr', 'r1, [sp, #0x208]'),
    0x26ac0: ('addne', 'r0, sp, #4'),
    0x26ac4: ('blxne', 'r1'),
    0x28008: ('ldr', 'r5, [pc, #0x118]'),
    0x2800c: ('bl', '#0x5ed8'),
    0x28010: ('beq', '#0x2809c'),
    0x28014: ('mov', 'r0, #1'),
    0x28020: ('str', 'r0, [sp]'),
    0x28038: ('cmp', 'r2, #0x1c'),
    0x28040: ('strhi', 'r0, [sp]'),
    0x28044: ('cmp', 'r1, #5'),
    0x2804c: ('strhi', 'r0, [sp]'),
    0x28054: ('beq', '#0x280a0'),
    0x28098: ('mov', 'r0, #1'),
    0x2809c: ('str', 'r0, [sp]'),
    0x280a0: ('mov', 'r1, sp'),
    0x280a4: ('bl', '#0x2838c'),
    0x5edc: ('mov', 'r4, r0'),
    0x5ee0: ('bl', '#0x5818'),
    0x5818: ('ldr', 'r0, [r5]'),
    0x581c: ('cmp', 'r0, #0'),
    0x28390: ('ldr', 'r0, [r4]'),
    0x28394: ('bl', '#0x7daac'),
    0x280c0: ('mov', 'r4, r0'),
    0x280c4: ('bl', '#0x27be8'),
    0x280c8: ('b', '#0x24124'),
    0x24124: ('bl', '#0x1a378'),
    0x24128: ('str', 'r0, [sp]'),
    0x2412c: ('ldr', 'r0, [r4]'),
    0x24130: ('b', '#0x2410c'),
    0x1a378: ('mov', 'r1, sp'),
    0x1a37c: ('mov', 'r0, #1'),
    0x2410c: ('bl', '#0x7daac'),
    0x7dab0: ('mov', 'r2, #4'),
    0x7dab4: ('bl', '#0x254e8'),
    0x266b4: ('cmp', 'r0, #0'),
    0x266b8: ('cmpne', 'r1, #0'),
    0x266bc: ('cmpne', 'r2, #0'),
    0x254fc: ('ldr', 'r3, [pc, #0x6b4]'),
    0x25504: ('str', 'r3, [sp]'),
    0x25508: ('str', 'r0, [sp, #0x94]'),
    0x25510: ('add', 'r0, r5, #4'),
    0x25514: ('bl', '#0x18dbb0'),
    0x25530: ('ldr', 'r2, [pc, #0x670]'),
    0x2553c: ('bl', '#0x126d88'),
    0x252b0: ('ldr', 'r2, [pc, #0x8f0]'),
    0x252bc: ('bl', '#0x126e08'),
    0x252e0: ('ldr', 'r0, [sp, #0x10]'),
    0x252e8: ('cmp', 'r0, r1'),
    0x252ec: ('bne', '#0x25304'),
    0x252f0: ('ldr', 'r1, [sp, #0xa4]'),
    0x252f4: ('cmp', 'r1, #0'),
    0x252f8: ('addne', 'r0, sp, #0x14'),
    0x252fc: ('blxne', 'r1'),
}

LITERALS = {
    0x150070: 0x10020,
    0x150084: 0x1f00e1,
    0x163ce4: 0x163c00,
    0x163d60: 0x163d40,
    0x26e6c: 0x28004,
    0x26e98: 0x280bc,
    0x26cd4: 0xc14e1258,
    0x26a90: 0xc14e1258,
    0x28008: 0xc1413b38,
    0x254fc: 0x80000f00,
    0x25530: 0xc14e1248,
    0x252b0: 0xc14e1248,
    0x252e4: 0x80000f00,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, value in LITERALS.items():
        assert int(im.disasm(pc, pc+4)[0]['literal']['u32'], 16) == value
    switch_rows = []
    for index in range(8):
        address = 0x15011c + index*2
        offset = struct.unpack('<H', im.read(address, 2))[0]
        switch_rows.append({'index':index, 'entry_vma':f'0x{address:08x}',
                            'entry_hex':im.read(address,2).hex(),
                            'target':f'0x{0x150120 + offset*4:08x}'})
    assert switch_rows[3]['target'] == '0x0015014c'
    assert 0x10020 + 1 + 0x1f00e1 == 0x200102
    windows = {}
    for name, start, end in (
        ('builder_pointer', 0x163ce0, 0x163cf0),
        ('outer_event_selector', 0x150064, 0x150094),
        ('nested_case_selector', 0x1500fc, 0x15011c),
        ('nested_case_three', 0x15014c, 0x150170),
        ('second_pointer', 0x163d54, 0x163d6c),
        ('first_queue_wrappers', 0x26e64, 0x26ea0),
        ('first_queue_send', 0x26c94, 0x26cf8),
        ('first_queue_receive', 0x26a6c, 0x26ae4),
        ('builder_handler', 0x28004, 0x280ac),
        ('builder_status_origin', 0x5ed8, 0x5ee8),
        ('builder_callback_forward', 0x2838c, 0x2839c),
        ('second_handler', 0x280bc, 0x280cc),
        ('second_status_and_forward', 0x24124, 0x24134),
        ('constant_one', 0x1a378, 0x1a384),
        ('special_queue_wrapper', 0x7daac, 0x7dabc),
        ('special_queue_send', 0x254e8, 0x25558),
        ('special_queue_receive', 0x252b0, 0x25304),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Conditional two-queue transport and indirect invocation of 0x163c00/0x163d40',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literal_values': {f'0x{pc:08x}':f'0x{value:08x}' for pc,value in LITERALS.items()},
        'nested_switch_rows': switch_rows,
        'windows': windows,
        'path_models': [
            {'source': '0x163c60', 'first_handler': '0x28004', 'deferred_callback': '0x163c00',
             'status_word': '1 if first handler passes its saved guards; 0 on its two shown local rejection branches',
             'second_handler': '0x252e0', 'indirect_call': 'blx 0x163c00 with pointer to status word'},
            {'source': '0x163d54', 'first_handler': '0x280bc', 'deferred_callback': '0x163d40',
             'status_word': '1 at 0x1a37c if 0x27be8 returns and path reaches 0x24124',
             'second_handler': '0x252e0', 'indirect_call': 'blx 0x163d40 with pointer to status word'},
        ],
        'limits': [
            'Both queue sends/receives, dispatch of the first handler, and special-message gates are conditional.',
            'The path from staged 0x163be8 to its invocation is still not established.',
            'No live camera state or first-pair ATT policy is measured.',
        ],
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; two saved callbacks reach conditional indirect BLX through two queues')


if __name__ == '__main__':
    main()
