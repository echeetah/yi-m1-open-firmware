#!/usr/bin/env python3
"""Check the final preference=1 router suffix and the c1a0c helper."""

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
        'router': im.disasm(0xb1930, 0xb19c8),
        'second_direct_wrapper_caller': im.disasm(0xb4c20, 0xb4c38),
        'zero_pair': im.disasm(0x11b02c, 0x11b038),
        'field_wrapper': im.disasm(0xc1a0c, 0xc1a14),
        'field_helper': im.disasm(0x9dfe4, 0x9dff8),
        'common_read': im.disasm(0x18b70, 0x18b80),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0xb193c: ('ldr', 'r3, [pc, #0x4a8]'),
        0xb1940: ('ldrb', 'r0, [r3, #0xc]'),
        0xb1948: ('subs', 'r2, r0, #1'),
        0xb1950: ('beq', '#0xb197c'),
        0xb1984: ('bl', '#0xb183c'),
        0xb1988: ('bl', '#0x11b02c'),
        0xb198c: ('bl', '#0xc1a0c'),
        0xb1990: ('cmp', 'r0, #0'),
        0xb199c: ('blne', '#0xb495c'),
        0xb19a0: ('mov', 'r0, #5'),
        0xb19a4: ('b', '#0xb19c4'),
        0xb19c4: ('bl', '#0xb4cf0'),
        0xb4c28: ('bl', '#0x11b02c'),
        0xb4c2c: ('bl', '#0xc1a0c'),
        0x11b02c: ('mov', 'r1, #0'),
        0x11b030: ('mov', 'r0, r1'),
        0x11b034: ('mov', 'pc, lr'),
        0xc1a0c: ('ldr', 'r2, [pc, #0x254]'),
        0xc1a10: ('b', '#0x9dfe4'),
        0x9dfe4: ('cmp', 'r0, #1'),
        0x9dfe8: ('bne', '#0x9dff4'),
        0x9dff0: ('strls', 'r1, [r2]'),
        0x9dff4: ('b', '#0x18b78'),
        0x18b74: ('streq', 'r1, [r2]'),
        0x18b78: ('ldr', 'r0, [r2]'),
        0x18b7c: ('bx', 'lr'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0xb193c]['literal']['u32'] == '0xc140116c'
    assert rows[0xc1a0c]['literal']['u32'] == '0xc1420670'
    wrapper_direct = im.branch_candidates([0xc1a0c])['0x000c1a0c']
    assert [int(x['vma'], 16) for x in wrapper_direct] == [0xb198c, 0xb4c2c]
    prior = out.parent / 'mode5-goal-decision-cutset-268.json'
    result = {
        'scope': 'path-specific normal-return final suffix from b1940=1 to b4cf0(5); no claim about arrival at b1940',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'wrapper_direct_calls': wrapper_direct,
        'windows': windows,
        'derived_conditional': {
            'byte_one_branch': 'b1940 byte 1 -> b1950 EQ -> b197c',
            'zero_pair': 'after b1984 normal return, 11b02c sets r1=0,r0=0',
            'field_read': 'c1a0c -> 9dfe4 with r0=0 skips its store and tails to 18b78, reading u32[0xc1420670]',
            'direct_wrapper_callers': 'both direct A32 callers b198c and b4c2c are immediately preceded by 11b02c, so use the read-only r0=0 path under normal return',
            'zero_field_suffix': 'if that read returns 0, b1990 skips b495c and b19a0 sets r0=5 for b19c4 -> b4cf0',
            'gate2': 'no gate c09b4bbc or selector c09b5214 read in this proven suffix; upstream conditions remain open',
        },
        'limits': [
            'c1420670=0 at this exact point is an unmeasured condition, not saved runtime fact.',
            'Earlier b2088/b183c effects, event/guard predicates, concurrency and persistence are not proven here.',
            'Indirect c1a0c callers and other computed writers of c1420670 are not excluded.',
            'Indirect hardware/backend behavior after b4cf0 is out of scope.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
