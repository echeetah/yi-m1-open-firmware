#!/usr/bin/env python3
"""Resolve the direct bit-25 fork of zero-marker extra call 116504."""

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
        'caller': im.disasm(0xb17a0, 0xb17ac),
        'trampoline': im.disasm(0x116504, 0x116508),
        'wrapper': im.disasm(0x215ba8, 0x215bb8),
        'bit_gate': im.disasm(0x21d584, 0x21d5cc),
        'bit_reader': im.disasm(0x5cf0, 0x5d34),
        'service_a': im.disasm(0x195928, 0x195978),
        'service_b': im.disasm(0x1959d4, 0x195a24),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb17a4: ('bl', '#0x116504'),
        0x116504: ('b', '#0x215ba8'),
        0x215ba8: ('str', 'lr, [sp, #-4]!'),
        0x215bac: ('bl', '#0x21d584'),
        0x215bb0: ('mov', 'r0, #0'),
        0x215bb4: ('pop', '{pc}'),
        0x21d588: ('mov', 'r0, #0x19'),
        0x21d58c: ('bl', '#0x5cf0'),
        0x21d590: ('cmp', 'r0, #0'),
        0x21d594: ('popeq', '{r0, r1, pc}'),
        0x21d598: ('ldr', 'r2, [pc, #0xf0]'),
        0x21d59c: ('ldr', 'r0, [r2]'),
        0x21d5a0: ('mvn', 'r1, #3'),
        0x21d5a4: ('bl', '#0x195928'),
        0x21d5a8: ('add', 'r3, sp, #4'),
        0x21d5ac: ('mov', 'r2, #1'),
        0x21d5b0: ('mov', 'r0, #0x3e8'),
        0x21d5b8: ('str', 'r0, [sp]'),
        0x21d5bc: ('ldr', 'r0, [r1]'),
        0x21d5c0: ('mov', 'r1, #3'),
        0x21d5c4: ('bl', '#0x1959d4'),
        0x21d5c8: ('pop', '{r0, r1, pc}'),
        0x5cf0: ('ldr', 'r1, [pc, #0x1b0]'),
        0x5cf4: ('ldr', 'r2, [r1]'),
        0x5cf8: ('cmp', 'r2, #0'),
        0x5cfc: ('moveq', 'r0, #0x100'),
        0x5d00: ('bxeq', 'lr'),
        0x5d04: ('cmp', 'r0, #0x80'),
        0x5d08: ('andlo', 'r1, r0, #0x1f'),
        0x5d14: ('asrlo', 'r0, r0, #5'),
        0x5d18: ('addlo', 'r2, r2, #0x24'),
        0x5d1c: ('ldrlo', 'r0, [r2, r0, lsl #2]'),
        0x5d20: ('movlo', 'r3, #1'),
        0x5d24: ('andlo', 'r0, r0, r3, lsl r1'),
        0x5d28: ('lsrlo', 'r0, r0, r1'),
        0x5d30: ('bx', 'lr'),
        0x195934: ('cmp', 'r1, #0x12c'),
        0x19593c: ('pophs', '{r4, r5, r6, r7, pc}'),
        0x195964: ('strne', 'r0, [r5, #0x14]'),
        0x1959e8: ('cmp', 'r0, #0x12c'),
        0x1959f0: ('pophs', '{r1, r4, r5, r6, r7, sl, fp, pc}'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0x5cf0]['literal']['u32'] == '0xc14de47c'
    assert rows[0x21d598]['literal']['u32'] == '0xc1459b0c'
    assert rows[0x21d5b4]['literal']['u32'] == '0xc1459b0c'
    prior = out.parent / 'mode5-zero-marker-46d28-283-v2.json'
    result = {
        'scope': 'selected 116504->21d584 bit 25 fork and immediate service calls',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            'bit': '5cf0(0x19) returns 0x100 when u32[c14de47c]==0; otherwise it extracts bit 25 from u32[u32[c14de47c]+0x24]',
            'fork': 'only a valid root pointer and cleared bit25 produce 0, causing immediate return at 21d594',
            'late': 'nonzero result calls 195928(handle=u32[c1459b0c], mask=~3) and 1959d4(handle=u32[c1459b0c], r1=3, r2=1, r3=stack+4, stack_timeout=1000) under normal returns',
            'wrapper': '215ba8 overwrites returned r0 with 0; caller does not branch on it',
            'limits': 'service effects, pointer validity, bit value, interrupts and preference noninterference not proven',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
