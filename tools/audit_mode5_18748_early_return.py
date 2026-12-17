#!/usr/bin/env python3
"""Check the conditional read-only early return in b16ec -> 18748."""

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
        '18748_entry': im.disasm(0x18748, 0x18764),
        'state_reader': im.disasm(0x34050, 0x34058),
        'byte_reader': im.disasm(0xf48c, 0xf494),
        'writer2_caller': im.disasm(0x110650, 0x11066c),
        'state_writer': im.disasm(0x34378, 0x3439c),
        'writer3': im.disasm(0x34494, 0x344c0),
        'writer0': im.disasm(0x344ec, 0x3450c),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb170c: ('mov', 'r0, #0'),
        0xb1710: ('bl', '#0x18360'),
        0xb1714: ('bl', '#0x18748'),
        0x18748: ('push', '{r4, r5, lr}'),
        0x1874c: ('mov', 'r5, #0'),
        0x18750: ('bl', '#0x34050'),
        0x18754: ('cmp', 'r0, #2'),
        0x18758: ('popeq', '{r4, r5, pc}'),
        0x34050: ('ldr', 'r1, [pc, #0x514]'),
        0x34054: ('b', '#0xf48c'),
        0xf48c: ('ldrb', 'r0, [r1]'),
        0xf490: ('bx', 'lr'),
        0x11065c: ('mov', 'r0, #2'),
        0x110660: ('bl', '#0x34378'),
        0x34378: ('ldr', 'r1, [pc, #0x1ec]'),
        0x34380: ('strb', 'r0, [r1]'),
        0x34390: ('ldr', 'r1, [pc, #0x208]'),
        0x34398: ('b', '#0xa4f1c'),
        0x34494: ('ldr', 'r5, [pc, #0xd0]'),
        0x344a8: ('mov', 'r0, #3'),
        0x344ac: ('strb', 'r0, [r5]'),
        0x344ec: ('mov', 'r6, #0'),
        0x34500: ('strb', 'r6, [r5]'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, value in [(0x34050, '0xc150b2bc'), (0x34378, '0xc150b2bc'),
                        (0x34494, '0xc150b2bc'), (0x34390, '0x15000002')]:
        assert rows[addr]['literal']['u32'] == value
    prior = out.parent / 'mode5-property-slot-init-272-v2.json'
    result = {
        'scope': 'conditional first branch of 18748 under current byte[c150b2bc]=2; not a complete b16ec trace',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'derived': {
            'early_exit': '34050 -> f48c reads byte[c150b2bc]; value 2 makes 18758 return before all later 18748 calls/stores',
            'writer2': '11065c sets r0=2 and 110660 calls 34378, which directly stores r0 to byte[c150b2bc]',
            'volatility': '344ac directly stores 3; 344ec sets r6=0 before 34500 stores r6, but intervening calls require a preservation audit. Value 2 at guard time cannot be inferred from saved image',
            'limits': 'path to 110660, normal return from its callee, timing against b16ec, effects of 18360 and other b16ec calls, IRQ/DMA and persistence are not proven',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
