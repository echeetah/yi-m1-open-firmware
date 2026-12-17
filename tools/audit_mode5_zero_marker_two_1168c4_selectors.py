#!/usr/bin/env python3
"""Trace two 1168c4 calls in 46d28(5) to distinct 10a4c selections."""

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
        'case_five': im.disasm(0x46df0, 0x46dfc) + im.disasm(0x46e34, 0x46e40)
                     + im.disasm(0x46f60, 0x46f70),
        'zero_then_one': im.disasm(0x4b350, 0x4b35c) + im.disasm(0x4b1b8, 0x4b1c8)
                         + im.disasm(0x30fd78, 0x30fd84),
        'packet_builder': im.disasm(0x1168c4, 0x116908),
        'fd960_trampoline': im.disasm(0x13d78, 0x13d7c),
        'fd960': im.disasm(0xfd960, 0xfd9a0) + im.disasm(0x1a6b0, 0x1a6b8),
        'selector': im.disasm(0x10a4c, 0x10adc),
        'selector_byte': im.disasm(0x2135f0, 0x2135fc),
        'send_prefix': im.disasm(0x211db4, 0x211dec),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0x46df0: ('bl', '#0x4b350'), 0x46df4: ('bl', '#0x4b1b8'),
        0x46df8: ('b', '#0x46e34'),
        0x4b350: ('ldrb', 'r5, [r4]'), 0x4b354: ('strb', 'r6, [r4]'),
        0x4b1bc: ('mov', 'r0, sp'), 0x4b1c0: ('bl', '#0x1168c4'),
        0x46e34: ('bl', '#0x30fd78'), 0x46e38: ('mov', 'r0, sp'),
        0x30fd78: ('mov', 'r0, #1'), 0x30fd7c: ('strb', 'r0, [r4]'),
        0x46f60: ('bl', '#0x1168c4'), 0x46f68: ('strb', 'r5, [r4]'),
        0x1168cc: ('bl', '#0xe144'),
        0x1168d0: ('bl', '#0x13d78'), 0x1168d4: ('str', 'r0, [sp, #0xb4]'),
        0x1168d8: ('mov', 'r0, #2'),
        0x1168dc: ('bl', '#0x13d78'), 0x1168e0: ('str', 'r0, [sp, #0xb8]'),
        0x1168e4: ('mov', 'r0, #3'),
        0x1168e8: ('bl', '#0xfd960'),
        0x1168ec: ('mov', 'r2, sp'), 0x1168f0: ('str', 'r0, [sp, #0xc4]'),
        0x1168f4: ('ldr', 'r1, [pc, #0x388]'),
        0x1168f8: ('mov', 'r0, r4'), 0x1168fc: ('bl', '#0x10a4c'),
        0x13d78: ('b', '#0xfd960'),
        0xfd970: ('ldr', 'r2, [pc, #0xa8]'),
        0xfd974: ('ldr', 'r1, [r2, r0, lsl #2]'),
        0xfd99c: ('b', '#0x1a6b0'),
        0x1a6b0: ('mov', 'r0, r1'), 0x1a6b4: ('bx', 'lr'),
        0x10a54: ('bl', '#0x34ec84'), 0x10a58: ('bl', '#0x3ff6b8'),
        0x10a60: ('bl', '#0x2135f0'), 0x10a64: ('cmp', 'r0, #0'),
        0x10a68: ('ldreq', 'r0, [r6, #0xb4]'), 0x10a6c: ('beq', '#0x10a94'),
        0x10a70: ('bl', '#0x2135f0'), 0x10a74: ('cmp', 'r0, #1'),
        0x10a78: ('ldreq', 'r0, [r6, #0xb8]'), 0x10a7c: ('beq', '#0x10a94'),
        0x10a94: ('ldrsb', 'r1, [r4, #2]'),
        0x10a98: ('str', 'r0, [sp, #0xc]'),
        0x10ad0: ('mov', 'r0, sp'), 0x10ad4: ('bl', '#0x211db4'),
        0x2135f0: ('ldr', 'r1, [pc, #0x10]'),
        0x2135f4: ('ldrb', 'r0, [r1]'),
        0x211dcc: ('ldr', 'r1, [pc, #0x66c]'),
        0x211ddc: ('bl', '#0x198eec'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, value in {
        0x1168f4: 0x3f4800, 0xfd970: 0xc15135d8,
        0x2135f0: 0xc157169b, 0x211dcc: 0xc1459b08,
    }.items():
        assert int(rows[addr]['literal']['u32'], 16) == value
    helper_prefixes = {
        'e144': im.disasm(0xe144, 0xe150),
        '34ec84': im.disasm(0x34ec84, 0x34ec90),
        '3ff6b8': im.disasm(0x3ff6b8, 0x3ff6c4),
    }
    assert [[(x['mnemonic'], x['operands']) for x in helper_prefixes[k]]
            for k in ('e144', '34ec84', '3ff6b8')] == [
        [('mov', 'r4, r0'), ('mov', 'r0, #1'), ('mov', 'pc, lr')],
        [('mov', 'r5, r1'), ('mov', 'r6, r2'), ('mov', 'pc, lr')],
        [('mov', 'r4, r0'), ('mov', 'r0, #0'), ('mov', 'pc, lr')],
    ]
    assert all(not x['mnemonic'].startswith(('str', 'stm')) for x in windows['fd960'])
    prior = out.parent / 'mode5-zero-marker-4bcb4-slow-287-v1.json'
    result = {
        'scope': 'conditional two-call selector path in 46d28(5), not full send completion',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'helper_prefixes': helper_prefixes,
        'derived': {
            'first': '4b350 writes c157169b=0 before first 1168c4; absent concurrent writer, 10a4c selects packet field +0xb4 filled by fd960(1)',
            'second': '30fd78 writes c157169b=1 before second 1168c4; absent concurrent writer, 10a4c selects packet field +0xb8 filled by fd960(2)',
            'handoff': 'selected pointer is copied to 10a4c local stack +0xc, then 211db4 is called with that local stack',
            'limits': '211db4/198eec delivery, fd960 runtime pointers, IRQ/alias writes and preference effects remain open',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
