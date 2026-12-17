#!/usr/bin/env python3
"""Trace selected case 5 of the sixth zero-marker callee 46d28(5)."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    windows = {
        'caller': im.disasm(0xb17b0, 0xb17b8),
        'entry_and_switch': im.disasm(0x46d28, 0x46da8),
        'selected_case': im.disasm(0x46df0, 0x46dfc) + im.disasm(0x46e30, 0x46e40)
                         + im.disasm(0x46f60, 0x46f74),
        'save_clear': im.disasm(0x4b350, 0x4b35c),
        'first_send': im.disasm(0x4b1b8, 0x4b1c8),
        'temporary_one': im.disasm(0x30fd78, 0x30fd84),
        'second_send': im.disasm(0x1168c4, 0x1168cc),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb17b0: ('mov', 'r0, #5'), 0xb17b4: ('bl', '#0x46d28'),
        0x46d2c: ('mov', 'r5, r0'), 0x46d30: ('mov', 'r6, #0'),
        0x46d6c: ('strb', 'r6, [r0]'), 0x46d74: ('strb', 'r6, [r0]'),
        0x46d78: ('bl', '#0x285bc'), 0x46d7c: ('cmp', 'r0, #1'),
        0x46d80: ('popeq', '{r0, r1, r2, r3, r4, r5, r6, r7, pc}'),
        0x46d84: ('ldr', 'r4, [pc, #0x290]'),
        0x46d88: ('ldr', 'r0, [pc, #0x290]'),
        0x46d8c: ('mov', 'r2, r5'), 0x46d90: ('add', 'r0, r0, #0x30'),
        0x46d94: ('mov', 'r1, #0x17'), 0x46d98: ('bl', '#0x18e764'),
        0x46d9c: ('ldr', 'r1, [pc, #0x280]'),
        0x46da0: ('add', 'r0, r0, r1'), 0x46da4: ('mov', 'pc, r0'),
        0x46df0: ('bl', '#0x4b350'), 0x46df4: ('bl', '#0x4b1b8'),
        0x46df8: ('b', '#0x46e34'),
        0x4b350: ('ldrb', 'r5, [r4]'), 0x4b354: ('strb', 'r6, [r4]'),
        0x4b358: ('mov', 'pc, lr'),
        0x4b1b8: ('mov', 'r7, lr'), 0x4b1bc: ('mov', 'r0, sp'),
        0x4b1c0: ('bl', '#0x1168c4'), 0x4b1c4: ('mov', 'pc, r7'),
        0x46e34: ('bl', '#0x30fd78'),
        0x46e38: ('mov', 'r0, sp'), 0x46e3c: ('b', '#0x46f60'),
        0x30fd78: ('mov', 'r0, #1'), 0x30fd7c: ('strb', 'r0, [r4]'),
        0x30fd80: ('mov', 'pc, lr'),
        0x46f60: ('bl', '#0x1168c4'),
        0x46f64: ('ldr', 'r0, [pc, #0xd8]'),
        0x46f68: ('strb', 'r5, [r4]'),
        0x46f6c: ('strb', 'r6, [r0]'),
        0x46f70: ('pop', '{r0, r1, r2, r3, r4, r5, r6, r7, pc}'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, value in {
        0x46d68: 0xc14c7b14, 0x46d70: 0xc14c7d59,
        0x46d84: 0xc157169b, 0x46d88: 0x52b3d4,
        0x46d9c: 0x46da8, 0x46f64: 0xc14c7d55,
    }.items():
        assert int(rows[addr]['literal']['u32'], 16) == value, hex(addr)
    base = im.u32(0x47020) + 0x30
    assert base == 0x52b404
    keys = im.read(base, 23)
    assert list(keys) == sorted(keys)
    index = keys.index(5)
    offset_addr = base - 2*index - 4
    offset = struct.unpack('<H', im.read(offset_addr, 2))[0]
    assert index == 3 and offset == 0x48 and 0x46da8 + offset == 0x46df0
    prior = out.parent / 'mode5-zero-marker-4bcb4-zero-285-v1.json'
    result = {
        'scope': 'selected 46d28(5) dispatch and direct temporary-byte sequence',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'key_span': im.span(base+index, 1), 'offset_span': im.span(offset_addr, 2),
        'derived': {
            'early': 'same 46d28 prefix: clear c14c7b14/c14c7d59 and return if u32[c150b268]==1',
            'dispatch': 'key 5 at index 3 has offset 0x48, so case is 46df0',
            'selected': '4b350 saves old u8[c157169b] to r5 and writes 0; 4b1b8 calls 1168c4; 30fd78 writes 1; 46f60 calls 1168c4 again; then old r5 is restored and c14c7d55 cleared',
            'limits': 'restoration requires nested calls to return preserving r4/r5/r6/r7; two 1168c4 effects and IRQ not closed',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
