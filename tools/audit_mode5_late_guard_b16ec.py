#!/usr/bin/env python3
"""Bounded byte audit of b16ec, the late USB guard's final helper."""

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
        'late_guard_call': im.disasm(0xb17f0, 0xb183c),
        'helper': im.disasm(0xb16ec, 0xb172c),
        'flag_test': im.disasm(0xb1fb0, 0xb1fc0),
        'byte_compare': im.disasm(0xef4e0, 0xef4ec),
        'message_two_variants': im.disasm(0xaa78c, 0xaa7ec),
        'message_common': im.disasm(0x109e5c, 0x109e94),
        'return_tail': im.disasm(0x19d44, 0x19d4c),
    }
    rows = {int(r['vma'], 16): r for w in windows.values() for r in w}
    expected = {
        0xb1824: ('bl', '#0xb16ec'),
        0xb16f0: ('bl', '#0xb1fb0'),
        0xb16f4: ('bne', '#0xb1708'),
        0xb16fc: ('mov', 'r0, #0'),
        0xb1700: ('bl', '#0xa4f1c'),
        0xb1708: ('bl', '#0xdb568'),
        0xb170c: ('mov', 'r0, #0'),
        0xb1710: ('bl', '#0x18360'),
        0xb1714: ('bl', '#0x18748'),
        0xb1718: ('mov', 'r0, #1'),
        0xb171c: ('bl', '#0xaa78c'),
        0xb1720: ('mov', 'r0, #3'),
        0xb1724: ('bl', '#0xaa78c'),
        0xb1728: ('b', '#0x19d44'),
        0xb1fb4: ('ldr', 'r1, [pc, #-0x158]'),
        0xb1fb8: ('bl', '#0xef4e0'),
        0xef4e0: ('ldrb', 'r0, [r1]'),
        0xef4e4: ('cmp', 'r0, #1'),
        0xaa794: ('subs', 'r1, r0, #1'),
        0xaa798: ('beq', '#0xaa7c4'),
        0xaa7a0: ('cmp', 'r1, #2'),
        0xaa7a4: ('bne', '#0xaa7e8'),
        0xaa7a8: ('bl', '#0xa563c'),
        0xaa7bc: ('bl', '#0xf3e08'),
        0xaa7c4: ('bl', '#0xa563c'),
        0xaa7dc: ('bl', '#0xf3ee4'),
        0xaa7e0: ('bl', '#0x109e5c'),
        0x109e64: ('bl', '#0xaa6ec'),
        0x109e68: ('bl', '#0x3fa4fc'),
        0x109e80: ('bl', '#0x2f5b0c'),
        0x19d44: ('mov', 'r0, #1'),
        0x19d48: ('pop', '{pc}'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0xb1fb4]['literal']['u32'] == '0xc14c7b2f'
    assert rows[0xb16f8]['literal']['u32'] == '0x15000003'
    direct_stores = [r for r in windows['helper'] if r['mnemonic'].startswith(('str', 'stm'))]
    assert [int(r['vma'], 16) for r in direct_stores] == [0xb16ec]
    result = {
        'scope': 'direct normal-return path b1824 -> b16ec; nested side effects are not excluded',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256((out.parent / 'mode5-router-final-suffix-269-v2.json').read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'direct_stores_in_b16ec': direct_stores,
        'windows': windows,
        'derived': {
            'branch': 'c14c7b2f==1 selects a4f1c(0,0x15000003), otherwise db568; both join at b170c',
            'common_calls': '18360 then 18748, followed by aa78c(1) then aa78c(3), on normal return',
            'two_message_paths': 'aa78c(1) selects aa7c4 and f3ee4; aa78c(3) selects aa7a8 and f3e08; both reach 109e5c',
            'return': 'b1728 branches to 19d44 which returns r0=1',
            'noninterference': 'not established: 18360,18748,aa78c and descendants may change runtime preference or event state',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
