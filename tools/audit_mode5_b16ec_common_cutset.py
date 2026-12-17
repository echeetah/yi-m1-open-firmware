#!/usr/bin/env python3
"""Check one coherent conditional path through b16ec's two common helpers."""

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
        'b16ec_common': im.disasm(0xb170c, 0xb172c),
        '18360': im.disasm(0x18360, 0x18414),
        '18360_init': im.disasm(0x3a298c, 0x3a2998),
        'aaebc': im.disasm(0xaaebc, 0xaaf14),
        'aaebc_compare': im.disasm(0x30fa6c, 0x30fa78),
        'aaebc_return': im.disasm(0xee7c, 0xee84),
        'r6_set': im.disasm(0x18da4, 0x18db0),
        'zero_pair': im.disasm(0x11b02c, 0x11b038),
        '18360_writer': im.disasm(0x18eb0, 0x18ef4),
        '18748_early': im.disasm(0x18748, 0x18760),
        '18748_reader': im.disasm(0x34050, 0x34058),
        'read_tail': im.disasm(0xf48c, 0xf494),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb170c: ('mov', 'r0, #0'),
        0xb1710: ('bl', '#0x18360'),
        0xb1714: ('bl', '#0x18748'),
        0xb1718: ('mov', 'r0, #1'),
        0xb171c: ('bl', '#0xaa78c'),
        0x18364: ('bl', '#0x3a298c'),
        0x18368: ('mov', 'r5, r0'),
        0x1836c: ('bl', '#0xaaebc'),
        0x18370: ('bl', '#0x18da4'),
        0x18374: ('subs', 'r0, r5, #1'),
        0x18378: ('blo', '#0x1838c'),
        0x1838c: ('bl', '#0xaaebc'),
        0x18390: ('cmp', 'r0, #0'),
        0x18394: ('bne', '#0x183c8'),
        0x183c8: ('mov', 'r2, #0xfa'),
        0x183cc: ('bl', '#0x11b02c'),
        0x183d0: ('bl', '#0x18eb0'),
        0x183d8: ('b', '#0x1840c'),
        0x1840c: ('and', 'r0, r4, #0xff'),
        0x3a298c: ('mov', 'r4, #0'),
        0x3a2990: ('mov', 'r6, r4'),
        0xaaec0: ('ldr', 'r5, [pc, #0x188]'),
        0xaaec4: ('ldr', 'r0, [r5, #0x54]'),
        0xaaec8: ('bl', '#0x30fa6c'),
        0xaaed0: ('beq', '#0xaaf0c'),
        0xaaf0c: ('mov', 'r4, #1'),
        0xaaf10: ('b', '#0xee7c'),
        0x30fa6c: ('mov', 'r4, #0'),
        0x30fa70: ('cmp', 'r0, #1'),
        0xee7c: ('mov', 'r0, r4'),
        0x18da4: ('cmp', 'r0, #0'),
        0x18da8: ('movne', 'r6, #1'),
        0x11b02c: ('mov', 'r1, #0'),
        0x11b030: ('mov', 'r0, r1'),
        0x18eb4: ('mov', 'r3, r0'),
        0x18ebc: ('cmp', 'r1, #0x1a'),
        0x18ec4: ('ldr', 'ip, [pc, #0xad8]'),
        0x18ec8: ('ldr', 'r5, [pc, #0xad8]'),
        0x18ecc: ('subs', 'r3, r3, #1'),
        0x18ed0: ('ldrlo', 'r3, [r5]'),
        0x18ed8: ('strlo', 'r3, [ip, r1, lsl #4]!'),
        0x18edc: ('strblo', 'r1, [ip, #8]'),
        0x18ee0: ('strlo', 'r2, [ip, #0xc]'),
        0x18ee8: ('strlo', 'r0, [ip, #4]'),
        0x18ef0: ('poplo', '{r4, r5, pc}'),
        0x18750: ('bl', '#0x34050'),
        0x18754: ('cmp', 'r0, #2'),
        0x18758: ('popeq', '{r4, r5, pc}'),
        0x34050: ('ldr', 'r1, [pc, #0x514]'),
        0x34054: ('b', '#0xf48c'),
        0xf48c: ('ldrb', 'r0, [r1]'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, value in [(0xaaec0, '0xc15103f0'), (0x18ec4, '0xc140ea40'),
                        (0x18ec8, '0xc14e1184'), (0x34050, '0xc150b2bc')]:
        assert rows[addr]['literal']['u32'] == value
    assert 0xc15103f0 + 0x54 == 0xc1510444
    assert {0xc140ea40 + k for k in [0, 4, 8, 12]}.isdisjoint({0xc1401178})
    prior = out.parent / 'mode5-18748-early-return-273-v2.json'
    result = {
        'scope': 'b16ec b170c onward, assuming two reads u32[c1510444]=1 and current u8[c150b2bc]=2, normal returns and valid stack',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            '18360_entry': 'b170c sets r0=0; 3a298c sets r4=r6=0, so 18360 r5=0',
            'aaebc_twice': 'u32[c1510444]=1 makes both aaebc calls return 1 via 30fa6c EQ -> aaf0c -> ee7c',
            '18360_branch': 'r5=0 makes 18378 BLO to 1838c; second aaebc=1 makes 18394 BNE to 183c8',
            '18360_effect': '11b02c sets r0=r1=0, r2 remains 0xfa; 18eb0 r0=0 takes LO stores only at c140ea40 offsets 0,4,8,12',
            '18748_effect': 'u8[c150b2bc]=2 makes 18758 return immediately after read-only 34050 -> f48c',
            'boundary': 'next b1718/b171c invokes aa78c(1); two aa78c calls and earlier b16ec fork conditions remain separate',
            'limits': 'joint RAM values and their timing with boot/event/guard are not observed; no claim about aa78c, IRQ/DMA, shadow source or actual backend5 execution',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
