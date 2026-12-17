#!/usr/bin/env python3
"""Anchor the conditional mode-5 callback registration and later indirect call."""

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
        'setup': im.disasm(0x2fe07c, 0x2fe0c0),
        'stack_triple': im.disasm(0x2fe528, 0x2fe534),
        'argument_bridge': im.disasm(0x3fee58, 0x3fee64),
        'service_wrapper': im.disasm(0x3eaf6c, 0x3eafb0),
        'dispatch': im.disasm(0x42c798, 0x42c7f0),
        'key_lookup': im.disasm(0x18e764, 0x18e7b4),
        'copy_triple': im.disasm(0x2ec4d8, 0x2ec50c),
        'later_event': im.disasm(0x2ec280, 0x2ec2f8),
        'second_indirect_call': im.disasm(0x2ec3c4, 0x2ec3e8),
        'second_caller': im.disasm(0x2ed248, 0x2ed25c),
    }
    rows = {int(x['vma'], 16): x for w in windows.values() for x in w}
    expected = {
        0x2fe08c: ('ldreq', 'r1, [pc, #0x3f4]'),
        0x2fe0a0: ('mov', 'r3, r1'),
        0x2fe0ac: ('bl', '#0x2fe528'),
        0x2fe0b0: ('bl', '#0x3fee58'),
        0x2fe0b4: ('mov', 'r1, #0'),
        0x2fe0b8: ('bl', '#0x3eaf6c'),
        0x2fe528: ('add', 'r0, sp, #8'),
        0x2fe52c: ('stm', 'r0, {r1, r2, r3}'),
        0x3fee58: ('mov', 'r2, r0'),
        0x3fee5c: ('mov', 'r0, r4'),
        0x3eaf70: ('push', '{r2, r3}'),
        0x3eaf74: ('push', '{ip, lr}'),
        0x3eafa0: ('add', 'r2, sp, #8'),
        0x3eafa4: ('mov', 'r0, r3'),
        0x3eafa8: ('bl', '#0x42c798'),
        0x42c79c: ('mov', 'r4, r2'),
        0x42c7c8: ('mov', 'r2, r1'),
        0x42c7cc: ('mov', 'r1, #0x17'),
        0x42c7d0: ('bl', '#0x18e764'),
        0x42c7d8: ('add', 'r0, r1, r0'),
        0x42c7dc: ('mov', 'pc, r0'),
        0x42c7e0: ('ldr', 'r0, [r4]'),
        0x42c7e4: ('bl', '#0x2ec4d8'),
        0x18e77c: ('ldrb', 'r4, [r0, r3]'),
        0x18e780: ('cmp', 'r2, r4'),
        0x18e798: ('ldrheq', 'r0, [r0]'),
        0x2ec4dc: ('ldrne', 'r1, [r0]'),
        0x2ec4e4: ('strne', 'r1, [r2]'),
        0x2ec4e8: ('ldrne', 'r1, [r0, #4]'),
        0x2ec4f0: ('strne', 'r1, [r2]'),
        0x2ec4f8: ('ldrne', 'r0, [r0, #8]'),
        0x2ec4fc: ('strne', 'r0, [r2]'),
        0x2ec294: ('and', 'r0, r0, #0x60'),
        0x2ec2a4: ('beq', '#0x2ec2c0'),
        0x2ec2c4: ('ldr', 'r2, [r0]'),
        0x2ec2cc: ('beq', '#0x2ec2b0'),
        0x2ec2dc: ('blx', 'r2'),
        0x2ec3c8: ('ldr', 'r2, [r1]'),
        0x2ec3e0: ('bxne', 'r2'),
        0x2ed24c: ('and', 'r0, r0, #0x60'),
        0x2ed250: ('cmp', 'r0, #0x20'),
        0x2ed254: ('bne', '#0x2ed298'),
        0x2ed258: ('bl', '#0x2ec3c4'),
    }
    for a, want in expected.items():
        got = rows[a]
        assert (got['mnemonic'], got['operands']) == want, (hex(a), got, want)
    literals = {
        0x2fe08c: 0x3047fc,
        0x2fe0a4: 0x2ff020,
        0x2fe0a8: 0x2ff0e4,
        0x42c7c0: 0x91a4c4,
        0x42c7d4: 0x42c7e0,
        0x2ec4e0: 0xc14615d8,
        0x2ec4ec: 0xc14615ec,
        0x2ec4f4: 0xc14615d0,
        0x2ec2c0: 0xc14615d0,
        0x2ec3c4: 0xc14615d0,
    }
    for a, value in literals.items():
        assert int(rows[a]['literal']['u32'], 16) == value, hex(a)
    keys = im.read(0x91a4f4, 23)
    assert keys == bytes.fromhex('00010207080c0e0f10111314191d1e202122292a2c2d2e')
    assert int.from_bytes(im.read(0x91a4f0, 2), 'little') == 0
    assert keys[0] == 0 and all(x > 0 for x in keys[1:]) and list(keys) == sorted(keys)
    calls = im.branch_candidates([0x2ec280, 0x2ec3c4, 0x2ec4d8, 0x42c798])
    assert [int(x['vma'], 16) for x in calls['0x002ec4d8']] == [0x42c7e4]
    assert 0x2ed258 in [int(x['vma'], 16) for x in calls['0x002ec3c4']]
    prior = out.parent / 'mode5-request-downstream-292.json'
    assert prior.exists()
    result = {
        'scope': 'conditional A32 setup and later event call, not observed camera execution',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'asserted_literals': {f'0x{a:08x}': f'0x{v:08x}' for a, v in literals.items()},
        'key_table': im.span(0x91a4f4, 23),
        'key_zero_offset': im.span(0x91a4f0, 2),
        'direct_branch_candidates': calls,
        'windows': windows,
        'derived_conditional': {
            'setup': 'r4=5 selects r3=3047fc; 2fe528 stores (2ff020,2ff0e4,3047fc) at local sp+8',
            'dispatch': '3fee58 and 3eaf6c pass pointer-to-pointer into 42c798 with key 0; sorted 23-byte table yields offset 0 -> 42c7e0',
            'registration': '42c7e0 dereferences pointer-to-pointer; 2ec4d8 copies third word 3047fc to c14615d0, subject to reaching this path and no intervening mutation',
            'later_call': '2ec280 reads c14615d0 and conditionally BLXes it when status mask is 0x20 and pointer nonzero; 2ec3c4 has a second indirect tail call',
            'limit': 'actual event, slot survival, callback return, enumeration, preference source and cold-boot persistence not established',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
