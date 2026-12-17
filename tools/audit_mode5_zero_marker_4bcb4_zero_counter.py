#!/usr/bin/env python3
"""Prove the exact early fork of the fifth zero-marker callee 4bcb4(0)."""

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
        'caller': im.disasm(0xb17a8, 0xb17b0),
        'trampoline': im.disasm(0x4bcb4, 0x4bcbc),
        'prefix': im.disasm(0x4b5b4, 0x4b628),
        'early_tail': im.disasm(0x4bca8, 0x4bcb4),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb17a8: ('mov', 'r0, #0'), 0xb17ac: ('bl', '#0x4bcb4'),
        0x4bcb4: ('mov', 'r1, #0xf'), 0x4bcb8: ('b', '#0x4b5b4'),
        0x4b5b8: ('mov', 'r5, r1'), 0x4b5bc: ('ldr', 'r4, [pc, #0x914]'),
        0x4b5c0: ('cmp', 'r0, #0'), 0x4b5c4: ('ldrb', 'r0, [r4]'),
        0x4b5c8: ('bne', '#0x4b858'),
        0x4b5cc: ('sub', 'r0, r0, #1'), 0x4b5d0: ('strb', 'r0, [r4]'),
        0x4b5d4: ('ldrb', 'r1, [r4, #1]'),
        0x4b5d8: ('ands', 'r0, r0, #0xff'),
        0x4b5dc: ('orr', 'r1, r1, r5'), 0x4b5e0: ('strb', 'r1, [r4, #1]'),
        0x4b5e4: ('bne', '#0x4bca8'),
        0x4b5e8: ('cmp', 'r5, #0'), 0x4b5ec: ('beq', '#0x4b840'),
        0x4b5f0: ('ldrb', 'r0, [r4, #2]'),
        0x4b5f4: ('orr', 'r0, r0, r1'), 0x4b5f8: ('strb', 'r0, [r4, #1]'),
        0x4b5fc: ('bl', '#0xfc90'),
        0x4bca8: ('ldrb', 'r0, [r4]'),
        0x4bcac: ('strb', 'r0, [r4, #3]'),
        0x4bcb0: ('pop', '{r4, r5, r6, r7, pc}'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0x4b5bc]['literal']['u32'] == '0xc150c9ec'
    for old in range(256):
        new = (old - 1) & 0xff
        early = new != 0
        assert early == (old != 1)
    prior = out.parent / 'mode5-zero-marker-116504-284-v1.json'
    result = {
        'scope': 'fifth zero-marker extra callee 4bcb4(0) through exact old-count fork',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            'entry': 'r0=0 and r5=0x0f, r4=c150c9ec; old count is u8[r4]',
            'early': 'for all old count values except 1, u8[r4] becomes (old-1)&255, u8[r4+1] |= 0x0f, and u8[r4+3] copies new count; no BL on this selected early path',
            'slow': 'only old count 1 falls through to u8[r4+1] |= u8[r4+2] and BL fc90, followed by unresolved branch-heavy body',
            'limits': 'prior 4bcb4(1) increments count only under its own normal-return/preservation assumptions; intervening 46d28(7)/116504 and IRQ may alter it',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
