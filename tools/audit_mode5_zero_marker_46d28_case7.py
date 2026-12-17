#!/usr/bin/env python3
"""Trace selected 46d28(7) switch branch and immediate nested reset effects."""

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
        'caller': im.disasm(0xb179c, 0xb17a4),
        'entry_and_switch': im.disasm(0x46d28, 0x46da8),
        'selected_case': im.disasm(0x46e00, 0x46e0c),
        'common_tail': im.disasm(0x46f74, 0x46f80),
        'early_predicate': im.disasm(0x285bc, 0x285c4) + im.disasm(0xf10c, 0xf114),
        'switch_lookup': im.disasm(0x18e764, 0x18e7b4),
        'byte_setter': im.disasm(0xa20b4, 0xa20c0),
        'reset_helper': im.disasm(0x4b570, 0x4b5b4),
        'byte_clearer': im.disasm(0xb79e4, 0xb79f0),
        'nested_case_zero': im.disasm(0xe1f80, 0xe1fa4) + im.disasm(0xe1fec, 0xe1ff0),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb179c: ('mov', 'r0, #7'), 0xb17a0: ('bl', '#0x46d28'),
        0x46d2c: ('mov', 'r5, r0'),
        0x46d68: ('ldr', 'r0, [pc, #0x2a4]'), 0x46d6c: ('strb', 'r6, [r0]'),
        0x46d70: ('ldr', 'r0, [pc, #0x2a0]'), 0x46d74: ('strb', 'r6, [r0]'),
        0x46d78: ('bl', '#0x285bc'), 0x46d7c: ('cmp', 'r0, #1'),
        0x46d80: ('popeq', '{r0, r1, r2, r3, r4, r5, r6, r7, pc}'),
        0x46d88: ('ldr', 'r0, [pc, #0x290]'),
        0x46d8c: ('mov', 'r2, r5'), 0x46d90: ('add', 'r0, r0, #0x30'),
        0x46d94: ('mov', 'r1, #0x17'), 0x46d98: ('bl', '#0x18e764'),
        0x46d9c: ('ldr', 'r1, [pc, #0x280]'),
        0x46da0: ('add', 'r0, r0, r1'), 0x46da4: ('mov', 'pc, r0'),
        0x46e00: ('ldr', 'r1, [pc, #0x210]'),
        0x46e04: ('bl', '#0xa20b4'), 0x46e08: ('b', '#0x46f74'),
        0x46f74: ('mvn', 'r0, #0'), 0x46f78: ('bl', '#0x4b570'),
        0x46f7c: ('pop', '{r0, r1, r2, r3, r4, r5, r6, r7, pc}'),
        0x285bc: ('ldr', 'r1, [pc, #0x7e0]'), 0x285c0: ('b', '#0xf10c'),
        0xf10c: ('ldr', 'r0, [r1]'), 0xf110: ('bx', 'lr'),
        0x18e77c: ('ldrb', 'r4, [r0, r3]'),
        0x18e780: ('cmp', 'r2, r4'), 0x18e794: ('subeq', 'r0, r0, r1'),
        0x18e798: ('ldrheq', 'r0, [r0]'),
        0xa20b4: ('mov', 'r0, #1'), 0xa20b8: ('strb', 'r0, [r1]'),
        0x4b574: ('mov', 'r4, r0'), 0x4b578: ('tst', 'r4, #2'),
        0x4b57c: ('blne', '#0x534a8'),
        0x4b580: ('tst', 'r4, #1'), 0x4b588: ('bl', '#0xb79e4'),
        0x4b58c: ('tst', 'r4, #8'), 0x4b594: ('bl', '#0xb79e4'),
        0x4b598: ('tst', 'r4, #0x20'), 0x4b5a0: ('bl', '#0xb79e4'),
        0x4b5a4: ('tst', 'r4, #0x40'), 0x4b5a8: ('movne', 'r0, #0'),
        0x4b5ac: ('blne', '#0xe1f80'),
        0xb79e4: ('movne', 'r0, #0'), 0xb79e8: ('strbne', 'r0, [r1]'),
        0xe1f90: ('cmp', 'r0, #5'), 0xe1f9c: ('ldrb', 'r1, [r1, r0]'),
        0xe1fa0: ('add', 'pc, pc, r1, lsl #2'),
        0xe1fec: ('ldrb', 'r4, [r5]'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    literals = {
        0x46d68: 0xc14c7b14, 0x46d70: 0xc14c7d59,
        0x285bc: 0xc150b268, 0x46d88: 0x52b3d4,
        0x46d9c: 0x46da8, 0x46e00: 0xc14c7d59,
        0x4b584: 0xc14e11d0, 0x4b590: 0xc14e11cd,
        0x4b59c: 0xc14e11cf,
        0xe1f8c: 0xc09b5519,
    }
    for addr, value in literals.items():
        assert int(rows[addr]['literal']['u32'], 16) == value, hex(addr)
    base = im.u32(0x47020) + 0x30
    assert base == 0x52b404
    table = []
    for i, key in enumerate(im.read(base, 23)):
        target_addr = base - 2*i - 4
        offset = struct.unpack('<H', im.read(target_addr, 2))[0]
        table.append({'index': i, 'key': key, 'offset': offset,
                      'key_span': im.span(base+i, 1), 'offset_span': im.span(target_addr, 2)})
    assert [x['key'] for x in table] == sorted(x['key'] for x in table)
    selected = [x for x in table if x['key'] == 7]
    assert len(selected) == 1 and selected[0]['index'] == 5 and selected[0]['offset'] == 0x58
    assert im.read(0xe1fa8, 1) == b'\x11'  # e1f80(0) -> e1fa8 + 0x11*4 = e1fec
    assert 0xe1fa8 + im.read(0xe1fa8, 1)[0]*4 == 0xe1fec
    prior = out.parent / 'mode5-zero-marker-4bcb4-282-v2.json'
    result = {
        'scope': 'selected 46d28(7) case, direct prefix stores, and immediate 4b570(-1) effects',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'switch_table': table,
        'nested_switch_byte_span': im.span(0xe1fa8, 1),
        'derived': {
            'early': '285bc reads u32[c150b268]; equal to 1 returns after clearing c14c7b14 and c14c7d59',
            'selected': 'for input 7, lookup index 5 returns 0x58; pc=46da8+0x58=46e00',
            'late': 'on normal returns and early predicate !=1, a20b4 sets c14c7d59=1; 4b570(-1) invokes three b79e4 clears of c14e11d0/cd/cf and e1f80(0) selects read at e1fec',
            'limits': 'other nested effects, register/flag preservation, interrupt interference and camera state are not closed; no preference noninterference claim',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
