#!/usr/bin/env python3
"""Verify the two a2568 IPC table targets and their direct read-only callback bodies."""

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
        'first_guard_entry': im.disasm(0xb177c, 0xb1788),
        'builder_first': im.disasm(0xa2568, 0xa25b0),
        'builder_second': im.disasm(0xa25c0, 0xa25f4),
        'inter_request_helper': im.disasm(0x97f30, 0x97f3c),
        'packet_pointer_first': im.disasm(0xf09f8, 0xf0a04),
        'packet_pointer_second': im.disasm(0x163ac8, 0x163ad4),
        'validator': im.disasm(0xaa724, 0xaa75c),
        'table_select': im.disasm(0x2f703c, 0x2f70b4),
        'callback_first': im.disasm(0x2f751c, 0x2f7578),
        'callback_second': im.disasm(0x2f7578, 0x2f763c),
        'return_tail': im.disasm(0xa50a8, 0xa50b4),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb177c: ('bl', '#0xa295c'),
        0xa2598: ('ldr', 'r0, [pc, #0x340]'),
        0xa259c: ('bl', '#0xf09f8'),
        0xa25a0: ('bl', '#0x109e5c'),
        0xa25dc: ('ldr', 'r0, [pc, #0x300]'),
        0xa25c0: ('ldr', 'r0, [r5, #8]'),
        0xa25c4: ('ldrb', 'r7, [r5, #4]'),
        0xa25c8: ('bl', '#0x97f30'),
        0xa25e0: ('bl', '#0x163ac8'),
        0xa25e4: ('bl', '#0x109e5c'),
        0x97f30: ('cmp', 'r0, #1'),
        0x97f34: ('moveq', 'r7, #0'),
        0x97f38: ('mov', 'pc, lr'),
        0xf09f8: ('str', 'r0, [sp, #0x20]'),
        0xf09fc: ('add', 'r0, sp, #0x20'),
        0x163ac8: ('str', 'r0, [sp, #4]'),
        0x163acc: ('add', 'r0, sp, #4'),
        0xaa724: ('ldrb', 'r0, [r5, #2]'),
        0xaa728: ('subs', 'r0, r0, #2'),
        0xaa72c: ('bls', '#0xaa740'),
        0xaa73c: ('bne', '#0xaa744'),
        0xaa748: ('bl', '#0x195c58'),
        0xaa750: ('tst', 'r0, #4'),
        0x2f703c: ('ldrb', 'r2, [r4, #2]'),
        0x2f7040: ('ldrb', 'r0, [r4, #3]'),
        0x2f7048: ('orr', 'r1, r0, r2, lsl #4'),
        0x2f704c: ('and', 'r1, r1, #0xff'),
        0x2f7050: ('rsb', 'r1, r1, r1, lsl #2'),
        0x2f7054: ('ldr', 'sl, [pc, #0xbd8]'),
        0x2f7058: ('lsl', 'r1, r1, #3'),
        0x2f709c: ('ldrh', 'fp, [sl, #8]'),
        0x2f70ac: ('blx', 'r1'),
        0x2f751c: ('ldr', 'r3, [pc, #0x714]'),
        0x2f7528: ('ldr', 'r3, [r1, #0x3ac]'),
        0x2f7574: ('b', '#0xa50a8'),
        0x2f7578: ('ldr', 'r0, [pc, #0x6dc]'),
        0x2f7584: ('ldr', 'r0, [r1]'),
        0x2f7588: ('ldr', 'r1, [r0, #0x1a4]!'),
        0x2f7638: ('b', '#0xa50a8'),
        0xa50a8: ('lsl', 'r0, r0, #0x10'),
        0xa50ac: ('lsr', 'r0, r0, #0x10'),
        0xa50b0: ('bx', 'lr'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, want in {
        0xa2598: '0x0b030002', 0xa25dc: '0x0c030002',
        0x2f7054: '0x0085bb58',
        0x2f751c: '0xc14616d4', 0x2f7578: '0x0085d384',
    }.items():
        assert rows[addr]['literal']['u32'] == want, (hex(addr), rows[addr])
    records = {}
    for idx, callback in [(0x3b, 0x2f751c), (0x3c, 0x2f7578)]:
        addr = 0x85bb58 + idx * 24
        data = im.read(addr, 24)
        words = [int.from_bytes(data[i:i + 4], 'little') for i in range(0, 24, 4)]
        assert words == [0, 0x2f6fc0, 0xffff, callback, 0, 0], (hex(addr), words)
        records[hex(idx)] = {'vma': hex(addr), 'bytes_hex': data.hex(), 'words': [hex(x) for x in words]}
    for name in ('callback_first', 'callback_second', 'return_tail'):
        assert all(not row['mnemonic'].startswith(('str', 'stm', 'swp')) for row in windows[name]), name
    prior = out.parent / 'mode5-aa78c-reply-277-v4.json'
    result = {
        'scope': 'two mandatory first-pass a2568 IPC packets and their table callbacks, conditional delivery',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'windows': windows, 'records': records,
        'derived': {
            'indexes': '0b030002 and 0c030002 give input[2]=03, input[3]=0b/0c, dispatch indexes 3b/3c',
            'callbacks': 'active slot1 mask ffff selects 2f751c / 2f7578; both are direct read/bitfield computations ending in a50a8 (u16 return)',
            'direct_nonwriter': 'the two callback bodies contain no direct store and no call other than their return-tail branch; they cannot directly write preference c1401178',
            'inter_request_helper': '97f30 only compares its r0 to 1, conditionally zeros r7, and returns; it does not write RAM',
            'limits': 'a2568 still contains response-dependent logic and later mandatory a26dc; task-status and queue delivery unmeasured, other participants and carrier persistence unknown',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
