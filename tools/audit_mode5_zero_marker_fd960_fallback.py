#!/usr/bin/env python3
"""Check fd960(1/2) fallback words against the 211db4/211bf4 address gates."""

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
        'fd960': im.disasm(0xfd960, 0xfd9a0) + im.disasm(0x1a6b0, 0x1a6b8),
        'selected_callers': im.disasm(0x1168cc, 0x1168ec),
        'address_adjustment': im.disasm(0x211dfc, 0x211e1c),
        'hardware_validation': im.disasm(0x211bfc, 0x211c50),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0x1168d0: ('bl', '#0x13d78'), 0x1168d4: ('str', 'r0, [sp, #0xb4]'),
        0x1168d8: ('mov', 'r0, #2'), 0x1168dc: ('bl', '#0x13d78'),
        0x1168e0: ('str', 'r0, [sp, #0xb8]'),
        0xfd960: ('sub', 'r1, r0, #1'),
        0xfd964: ('cmp', 'r1, #5'),
        0xfd970: ('ldr', 'r2, [pc, #0xa8]'),
        0xfd974: ('ldr', 'r1, [r2, r0, lsl #2]'),
        0xfd978: ('cmp', 'r1, #0'),
        0xfd97c: ('bne', '#0xfd99c'),
        0xfd980: ('subs', 'r2, r0, #1'),
        0xfd984: ('cmp', 'r2, #3'),
        0xfd988: ('ldrls', 'r1, [pc, #0xa0]'),
        0xfd98c: ('ldrls', 'r1, [r1, r0, lsl #2]'),
        0xfd99c: ('b', '#0x1a6b0'),
        0x1a6b0: ('mov', 'r0, r1'), 0x1a6b4: ('bx', 'lr'),
        0x211dfc: ('ldr', 'r0, [sp, #0xc]'),
        0x211e00: ('lsl', 'r0, r0, #2'),
        0x211e04: ('cmp', 'r0, #0x80000000'),
        0x211e08: ('bls', '#0x211e1c'),
        0x211e14: ('sub', 'r1, r1, #0x20000000'),
        0x211bfc: ('ldm', 'r7, {r0, r1, r5, r6, fp, ip, lr}'),
        0x211c0c: ('mov', 'sl, r0'),
        0x211c20: ('cmp', 'sl, #0x20000000'),
        0x211c24: ('bhs', '#0x211c48'),
        0x211c28: ('cmp', 'r0, #3'),
        0x211c2c: ('bhi', '#0x211c48'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0xfd970]['literal']['u32'] == '0xc15135d8'
    assert rows[0xfd988]['literal']['u32'] == '0x0054b5e4'
    fallback_base = 0x54b5e4
    candidates = []
    for selector, expected_word in [(1, 0x00d68400), (2, 0x0115cc00)]:
        address = fallback_base + 4*selector
        word = im.u32(address)
        assert word == expected_word
        assert ((word << 2) & 0xffffffff) <= 0x80000000
        assert word < 0x20000000
        candidates.append({
            'selector': selector,
            'runtime_slot_address': hex(0xc15135d8 + 4*selector),
            'fallback_span': im.span(address, 4),
            'fallback_word': hex(word),
            'shifted_word': hex((word << 2) & 0xffffffff),
        })
    prior = out.parent / 'mode5-zero-marker-211db4-mmio-289-v2.json'
    result = {
        'scope': 'fd960(1/2) fallback words and first selected-address guards only',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'candidates': candidates,
        'derived': {
            'fallback': 'if runtime slots c15135dc/e0 are zero, fd960(1/2) returns 00d68400 / 0115cc00',
            'address_gates': 'both fallback words avoid 211db4 subtraction and pass 211bf4 sl<0x20000000',
            'limits': 'runtime slots may override; other packet fields and handle gate remain unknown; no claim that hardware write or backend mode 5 occurs',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
