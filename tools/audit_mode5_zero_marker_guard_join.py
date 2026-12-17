#!/usr/bin/env python3
"""Verify that zero c14e11ca takes an additional-callee route, then rejoins guard."""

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
        'marker_branch': im.disasm(0xb177c, 0xb17cc),
        'backedge': im.disasm(0xb1830, 0xb183c),
        'read_helper': im.disasm(0xf6e48, 0xf6e54),
        'extra_callee_38858': im.disasm(0x38858, 0x3885c),
        'extra_callee_4bcb4': im.disasm(0x4bcb4, 0x4bcbc),
        'extra_callee_46d28': im.disasm(0x46d28, 0x46d34),
        'extra_callee_116504': im.disasm(0x116504, 0x116508),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb177c: ('bl', '#0xa295c'),
        0xb1780: ('ldr', 'r1, [pc, #0x6d8]'),
        0xb1784: ('bl', '#0xf6e48'),
        0xb1788: ('bne', '#0xb17b8'),
        0xb178c: ('mov', 'r0, #1'),
        0xb1790: ('bl', '#0x38858'),
        0xb1794: ('mov', 'r0, #1'),
        0xb1798: ('bl', '#0x4bcb4'),
        0xb179c: ('mov', 'r0, #7'),
        0xb17a0: ('bl', '#0x46d28'),
        0xb17a4: ('bl', '#0x116504'),
        0xb17a8: ('mov', 'r0, #0'),
        0xb17ac: ('bl', '#0x4bcb4'),
        0xb17b0: ('mov', 'r0, #5'),
        0xb17b4: ('bl', '#0x46d28'),
        0xb17b8: ('mov', 'r0, #1'),
        0xb17bc: ('bl', '#0x33d64'),
        0xb17c0: ('mov', 'r0, #0'),
        0xb17c4: ('bl', '#0x38858'),
        0xb17c8: ('b', '#0xb1830'),
        0xb1830: ('cmp', 'r5, #0'),
        0xb1834: ('beq', '#0xb17cc'),
        0xf6e48: ('ldrb', 'r0, [r1]'),
        0xf6e4c: ('cmp', 'r0, #0'),
        0xf6e50: ('mov', 'pc, lr'),
        0x38858: ('b', '#0x1165e0'),
        0x4bcb4: ('mov', 'r1, #0xf'),
        0x4bcb8: ('b', '#0x4b5b4'),
        0x46d28: ('push', '{r0, r1, r2, r3, r4, r5, r6, r7, lr}'),
        0x116504: ('b', '#0x215ba8'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0xb1780]['literal']['u32'] == '0xc14e11ca'
    prior = out.parent / 'mode5-ca04-prior-marker-279-v2.json'
    result = {
        'scope': 'local CFG of first guard iteration for c14e11ca=0, before second-pass reachability',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            'zero_path': 'f6e48 returns EQ for marker=0; b1788 NE not taken; six extra calls 38858(1),4bcb4(1),46d28(7),116504(),4bcb4(0),46d28(5)',
            'join': 'normal returns fall into b17b8 and shared 33d64(1),38858(0), then b1830; marker=0 does not itself force an early return',
            'limits': 'extra callees are not side-effect-bounded; r5 and preference preservation, hardware states, second pass, cold-boot source and backend5 unproved',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
