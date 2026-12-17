#!/usr/bin/env python3
"""Trace the first zero-marker extra call 38858(1) to its conditional MMIO boundary."""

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
        'caller': im.disasm(0xb178c, 0xb1798),
        'trampoline': im.disasm(0x38858, 0x3885c) + im.disasm(0x1165e0, 0x1165e4),
        'selector': im.disasm(0x38788, 0x387f8),
        'complement': im.disasm(0x38988, 0x38994),
        'setter_fork': im.disasm(0x2152d8, 0x2153b8),
        'mmio_writer': im.disasm(0x21b90c, 0x21b918),
        'writer_calls_a': im.disasm(0x21b864, 0x21b8ec),
        'writer_calls_b': im.disasm(0x21b73c, 0x21b7c4),
        'return_tail': im.disasm(0x107c0, 0x107c8),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb178c: ('mov', 'r0, #1'), 0xb1790: ('bl', '#0x38858'),
        0x38858: ('b', '#0x1165e0'), 0x1165e0: ('b', '#0x38788'),
        0x38790: ('subs', 'r0, r0, #1'),
        0x38794: ('blo', '#0x387b8'),
        0x38798: ('beq', '#0x387d4'),
        0x387d4: ('bl', '#0x38988'),
        0x387d8: ('and', 'r4, r0, #0x3f'),
        0x387dc: ('b', '#0x387e8'),
        0x387e8: ('bl', '#0x2151ec'),
        0x387ec: ('orr', 'r0, r0, r4'),
        0x387f0: ('bl', '#0x2152d8'),
        0x387f4: ('b', '#0x107c0'),
        0x38988: ('ldrb', 'r0, [r1]'),
        0x3898c: ('mvn', 'r0, r0'),
        0x2152e0: ('bl', '#0x2151ec'),
        0x2152ec: ('bl', '#0x215a14'),
        0x215314: ('cmp', 'r4, r5'),
        0x215318: ('bne', '#0x215324'),
        0x21531c: ('cmp', 'r4, #0x3f'),
        0x215320: ('bne', '#0x2153b0'),
        0x215394: ('bl', '#0x21b864'),
        0x21539c: ('bl', '#0x21b73c'),
        0x2153a0: ('ldr', 'r2, [pc, #0x100]'),
        0x2153ac: ('bl', '#0x195928'),
        0x2153b0: ('mov', 'r0, #0'),
        0x2153b4: ('pop', '{r4, r5, pc}'),
        0x21b8e4: ('bl', '#0x21b90c'),
        0x21b7b4: ('bl', '#0x21b90c'),
        0x21b90c: ('ldr', 'r1, [pc, #-0x4d8]'),
        0x21b910: ('str', 'r0, [r1]'),
        0x21b914: ('bx', 'lr'),
        0x107c0: ('mov', 'r0, #0'),
        0x107c4: ('pop', '{r4, pc}'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0x3878c]['literal']['u32'] == '0xc150b43c'
    assert rows[0x21b90c]['literal']['u32'] == '0x30190000'
    assert rows[0x2153a0]['literal']['u32'] == '0xc1459b10'
    prior = out.parent / 'mode5-zero-marker-guard-280-v1.json'
    result = {
        'scope': '38858(1) selected path up to conditional MMIO 30190000 writer and kernel notification',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            'entry': '38858(1)->1165e0->38788; r4=(~u8[c150b43c])&0x3f, then 2151ec and 2152d8',
            'fork': 'if 2152d8 computed r4==r5 and r4!=0x3f, it returns at 2153b0 before the shown 21b864/21b73c calls; otherwise it reaches both calls under normal returns',
            'external_effect': 'both 21b864 and 21b73c contain a direct call to 21b90c, which stores to MMIO 30190000 on their shown paths; 2152d8 also calls 195928 with handle from c1459b10',
            'limits': 'MMIO calls inside wrappers may be conditional; 2151ec/215a14 and other nested effects not fully closed; this does not prove preference noninterference or camera behavior',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
