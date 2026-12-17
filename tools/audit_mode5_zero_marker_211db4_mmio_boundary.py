#!/usr/bin/env python3
"""Trace selected 10a4c packet through 211db4 to conditional MMIO writes."""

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
        'caller': im.disasm(0x10a94, 0x10a9c) + im.disasm(0x10ad0, 0x10ad8),
        'wrapper': im.disasm(0x211db4, 0x211e7c),
        'device_fork': im.disasm(0x211bf4, 0x211ccc),
        'handle_entry': im.disasm(0x198eec, 0x198f28),
        'handle_exit': im.disasm(0x198d64, 0x198d8c),
        'copy_prefix': im.disasm(0x18dbb0, 0x18dbd4),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0x10a98: ('str', 'r0, [sp, #0xc]'),
        0x10ad0: ('mov', 'r0, sp'), 0x10ad4: ('bl', '#0x211db4'),
        0x211dbc: ('mov', 'r4, r0'),
        0x211dc8: ('bl', '#0x18df70'),
        0x211dcc: ('ldr', 'r1, [pc, #0x66c]'),
        0x211dd4: ('ldr', 'r0, [r1]'),
        0x211dd8: ('mov', 'r1, #1'),
        0x211ddc: ('bl', '#0x198eec'),
        0x211de0: ('cmp', 'r0, #0'),
        0x211de4: ('mvnne', 'r4, #0'),
        0x211de8: ('bne', '#0x211e70'),
        0x211dec: ('mov', 'r1, r4'),
        0x211df0: ('mov', 'r0, sp'),
        0x211df4: ('mov', 'r2, #0x28'),
        0x211df8: ('bl', '#0x18dbb0'),
        0x211dfc: ('ldr', 'r0, [sp, #0xc]'),
        0x211e04: ('cmp', 'r0, #0x80000000'),
        0x211e08: ('bls', '#0x211e1c'),
        0x211e10: ('ldr', 'r1, [sp, #0xc]'),
        0x211e14: ('sub', 'r1, r1, #0x20000000'),
        0x211e18: ('str', 'r1, [sp, #0xc]'),
        0x211e28: ('bl', '#0x5cb0'),
        0x211e24: ('ldr', 'r4, [pc, #0x618]'),
        0x211e2c: ('ldr', 'r1, [r4]'),
        0x211e30: ('orr', 'r1, r1, #0x100'),
        0x211e34: ('str', 'r1, [r4]'),
        0x211e38: ('mov', 'r0, sp'),
        0x211e3c: ('bl', '#0x211bf4'),
        0x211e44: ('ldr', 'r0, [pc, #0x5f8]'),
        0x211e4c: ('bic', 'r1, r1, #0x100'),
        0x211e50: ('str', 'r1, [r0]'),
        0x211e6c: ('bl', '#0x198d64'),
        0x211bf8: ('add', 'r7, r0, #0xc'),
        0x211bfc: ('ldm', 'r7, {r0, r1, r5, r6, fp, ip, lr}'),
        0x211c0c: ('mov', 'sl, r0'),
        0x211c20: ('cmp', 'sl, #0x20000000'),
        0x211c24: ('bhs', '#0x211c48'),
        0x211c28: ('cmp', 'r0, #3'),
        0x211c2c: ('bhi', '#0x211c48'),
        0x211c48: ('mvn', 'r0, #0'),
        0x211c4c: ('pop', '{r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
        0x211c78: ('ldr', 'r4, [pc, #0x7b8]'),
        0x211c84: ('str', 'r1, [r4, #4]'),
        0x211c88: ('str', 'sl, [r4, #0x10]'),
        0x211c8c: ('str', 'r5, [r4, #0x18]'),
        0x211c90: ('str', 'r6, [r4, #0x1c]'),
        0x211c94: ('str', 'fp, [r4, #0x14]'),
        0x211c98: ('str', 'r2, [r4, #0x20]'),
        0x211c9c: ('str', 'r3, [r4, #0x24]'),
        0x198efc: ('sub', 'r0, r3, #1'),
        0x198f00: ('cmp', 'r0, #0x1f4'),
        0x198f08: ('pophs', '{r1, r4, r5, r6, r7, sl, pc}'),
        0x198d70: ('cmp', 'r1, #0x1f4'),
        0x198d78: ('pophs', '{r4, r5, r6, r7, sl, pc}'),
        0x18dbb0: ('push', '{r0, lr}'),
        0x18dbcc: ('ldrb', 'r3, [r1], #1'),
        0x18dbd0: ('strb', 'r3, [r0], #1'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, value in {
        0x211dcc: 0xc1459b08, 0x211e24: 0x300022a4,
        0x211e44: 0x300022a4, 0x211c78: 0x30041000,
    }.items():
        assert int(rows[addr]['literal']['u32'], 16) == value
    prior = out.parent / 'mode5-zero-marker-two-selectors-288-v2.json'
    result = {
        'scope': 'conditional hardware boundary after temporary selector packet in 10a4c',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            'handle_gate': '211db4 proceeds beyond 198eec only if it returns zero for handle u32[c1459b08]',
            'copy': 'on this path, 18dbb0 copies 0x28 bytes from 10a4c local packet; selected pointer at +0xc reaches 211db4 local +0xc',
            'first_mmio': '211db4 sets then clears bit 8 of u32[0x300022a4] around 211bf4, under normal returns',
            'second_mmio': 'if 211bf4 payload validation passes, selected first packet word (possibly adjusted by -0x20000000 at 211e10-18) is stored to 0x30041010 after 0x30041004 control write',
            'limits': '198eec success, packet constraints, actual hardware response and preference effects not established; this is MMIO programming, not proven IPC delivery',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
