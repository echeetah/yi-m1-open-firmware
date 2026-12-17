#!/usr/bin/env python3
"""Verify the conditional receiver and its direct effects for b16ec aa78c packets."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    windows = {
        'object_initializer': im.disasm(0x2f5c34, 0x2f5c58),
        'packet_builders': im.disasm(0xaa78c, 0xaa7e8),
        'dispatch_entry': im.disasm(0x2f70e4, 0x2f7124),
        'dispatch_route': im.disasm(0x2f71f4, 0x2f72b4),
        'dispatch_table': im.disasm(0x2f7030, 0x2f70e4),
        'callback_argument': im.disasm(0x2f976c, 0x2f9780),
        'callback': im.disasm(0x2f9464, 0x2f9484),
        'effect': im.disasm(0x2f92c4, 0x2f9464),
        'mmio_read': im.disasm(0x2f6f9c, 0x2f700c),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0x2f5c40: ('ldr', 'r1, [pc, #0xa28]'),
        0x2f5c44: ('ldr', 'r0, [pc, #0xa40]'),
        0x2f5c4c: ('str', 'r0, [r1]'),
        0xaa7b4: ('ldr', 'r0, [pc, #0x81c]'),
        0xaa7b8: ('mov', 'ip, #0'),
        0xaa7bc: ('bl', '#0xf3e08'),
        0xaa7d0: ('ldr', 'r0, [pc, #0x800]'),
        0xaa7d8: ('ldr', 'r0, [pc, #0x7fc]'),
        0xaa7dc: ('bl', '#0xf3ee4'),
        0x2f70f0: ('ldrb', 'r1, [r0, #2]'),
        0x2f70f8: ('ldrb', 'r2, [r0, #3]'),
        0x2f7100: ('ldrb', 'r5, [r0, #4]'),
        0x2f7108: ('ldrb', 'r4, [r0, #5]'),
        0x2f7120: ('tst', 'r1, #0xf0'),
        0x2f71f4: ('orr', 'r1, r2, r1, lsl #4'),
        0x2f71f8: ('cmp', 'r1, #0xf4'),
        0x2f7244: ('cmp', 'r1, #0x74'),
        0x2f7274: ('cmp', 'r1, #0x38'),
        0x2f72b0: ('bl', '#0x2f7030'),
        0x2f703c: ('ldrb', 'r2, [r4, #2]'),
        0x2f7040: ('ldrb', 'r0, [r4, #3]'),
        0x2f7048: ('orr', 'r1, r0, r2, lsl #4'),
        0x2f704c: ('and', 'r1, r1, #0xff'),
        0x2f7050: ('rsb', 'r1, r1, r1, lsl #2'),
        0x2f7054: ('ldr', 'sl, [pc, #0xbd8]'),
        0x2f7058: ('lsl', 'r1, r1, #3'),
        0x2f709c: ('ldrh', 'fp, [sl, #8]'),
        0x2f70a8: ('bl', '#0x2f976c'),
        0x2f70ac: ('blx', 'r1'),
        0x2f976c: ('ldrb', 'r2, [r4, #5]'),
        0x2f9770: ('ldrb', 'r0, [r4, #4]'),
        0x2f9774: ('ldr', 'r1, [sl, #0xc]'),
        0x2f9778: ('orr', 'r0, r2, r0, lsl #8'),
        0x2f9478: ('mov', 'r4, r0'),
        0x2f947c: ('mov', 'r1, #2'),
        0x2f946c: ('bl', '#0x2f92c4'),
        0x2f92c8: ('ldr', 'r2, [pc, #-0x7a4]'),
        0x2f92d0: ('ldr', 'ip, [r2]'),
        0x2f92d8: ('addeq', 'r3, ip, #0x2e0'),
        0x2f9308: ('str', 'r2, [r3, #8]'),
        0x2f9314: ('sub', 'r6, r1, #1'),
        0x2f9318: ('beq', '#0x2f93f8'),
        0x2f932c: ('cmp', 'r6, #1'),
        0x2f9330: ('lslls', 'r5, r0, #0x14'),
        0x2f9334: ('lsrls', 'r5, r5, #0x1f'),
        0x2f933c: ('ldr', 'r2, [r3, #8]'),
        0x2f9340: ('bic', 'r2, r2, #8'),
        0x2f9344: ('lsl', 'r5, r5, #0x1f'),
        0x2f9348: ('orr', 'r2, r2, r5, lsr #28'),
        0x2f934c: ('str', 'r2, [r3, #8]'),
        0x2f93f4: ('b', '#0x2f9414'),
        0x2f93f8: ('cmp', 'r6, #1'),
        0x2f93fc: ('andls', 'r2, r0, #0x800'),
        0x2f9408: ('bicls', 'r0, r0, #8'),
        0x2f940c: ('orrls', 'r0, r0, r2, lsr #8'),
        0x2f9410: ('strls', 'r0, [r3, #8]'),
        0x2f9418: ('tst', 'r0, #8'),
        0x2f941c: ('beq', '#0x2f9430'),
        0x2f9430: ('cmp', 'r1, #1'),
        0x2f943c: ('cmp', 'r1, #2'),
        0x2f9440: ('mvnne', 'r5, #0'),
        0x2f9444: ('mvneq', 'r5, #0x20'),
        0x2f9448: ('bl', '#0x2f6f9c'),
        0x2f9450: ('and', 'r0, r0, r5'),
        0x2f9454: ('str', 'r0, [r6]'),
        0x2f9458: ('mov', 'r0, #1'),
        0x2f945c: ('str', 'r0, [r6, #0x174]'),
        0x2f6fa0: ('mov', 'r0, #0x28c'),
        0x2f6fa4: ('bl', '#0x2f6fd8'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    literals = {
        0x2f5c40: '0xc14616d4', 0x2f5c44: '0xdf368c00',
        0xaa7b4: '0x080d0002', 0xaa7d0: '0x080d0002',
        0xaa7d8: '0x00003ca0', 0x2f7054: '0x0085bb58',
        0x2f92c8: '0xc14616d4', 0x2f944c: '0x2200028c',
    }
    for addr, want in literals.items():
        assert rows[addr]['literal']['u32'] == want, (hex(addr), rows[addr])
    assert ((0x08 | (0x0d << 4)) & 0xff) == 0xd8
    table_address = 0x85bb58 + 0xd8 * 24
    assert table_address == 0x85cf98
    record = im.read(table_address, 24)
    words = [int.from_bytes(record[i:i + 4], 'little') for i in range(0, 24, 4)]
    assert words == [0, 0x2f6fc0, 0xffff, 0x2f9474, 0, 0]
    assert (0xa03c & 0x800) == 0
    assert (0 & 0x800) == 0
    assert (0xdf368c00 + 0x2e8) == 0xdf368ee8
    assert 0xc1401178 not in range(0xdf368c00, 0xdf368ee8 + 4)
    prior = out.parent / 'mode5-aa78c-ipc-gate-275-v1.json'
    result = {
        'scope': 'conditional 0d 08 receiver for two b16ec aa78c packets',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'table_record': {'vma': hex(table_address), 'bytes_hex': record.hex(), 'words_u32': [hex(x) for x in words]},
        'derived': {
            'packet_index': '0d 08 -> (08 | (0d << 4)) & ff = d8; not f4, 74 or 38 special dispatch case',
            'selected_slot': 'slot0 mask 0; slot1 mask ffff and callback 2f9474; slot2 mask 0',
            'callback_arguments': 'aa78c(1) input bytes a0 3c -> 2f92c4(r0=a03c,r1=2); aa78c(3) bytes 00 00 -> 2f92c4(r0=0,r1=2)',
            'bit3': 'for r1=2, both possible internal branches clear object+0x2e8 bit3 because both inputs have bit11=0',
            'direct_effect': 'callback writes through *c14616d4+0x2e0 and +0x2e8; branch bit3=0 reads MMIO 2200028c, masks bit5 and writes it back, then writes 1 to 22000400',
            'conditional_nonalias': 'if 2f5c34 initialized *c14616d4=df368c00 and no later pointer replacement or address remap occurred, direct callback object writes are in df368ee0..df368eeb, separate from preference c1401178',
            'limits': 'requires normal task status, live destination pointer, event-handle delivery and scheduler; no cold-boot persistence or total preference noninterference follows',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
