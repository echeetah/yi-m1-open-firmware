#!/usr/bin/env python3
"""Recheck the §15 decision points without claiming runtime persistence."""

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
        'shadow_to_ram': im.disasm(0xf5508, 0xf554c),
        'restore': im.disasm(0xb0af8, 0xb0b20),
        'guard_early': im.disasm(0xb172c, 0xb1764),
        'guard_late': im.disasm(0xb17dc, 0xb183c),
        'event_to_router': im.disasm(0xb1c28, 0xb1c88),
        'preference_router': im.disasm(0xb1930, 0xb19c8),
        'selector_router': im.disasm(0xc19d4, 0xc1a00),
        'late_r5_helper': im.disasm(0x312454, 0x312460),
    }
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    expected = {
        0xf5510: ('ldr', 'r1, [pc, #0x1bc]'),
        0xf5540: ('ldr', 'r0, [pc, #0x128]'),
        0xf5544: ('mov', 'r2, #0x4a0'),
        0xf5548: ('bl', '#0x18cbb4'),
        0xb0b00: ('ldrb', 'r0, [r4, #0x1cc]'),
        0xb0b1c: ('strb', 'r0, [r5, #0xc]'),
        0xb1734: ('bl', '#0xb1fe8'),
        0xb1744: ('mov', 'r5, r4'),
        0xb1750: ('mov', 'r6, r4'),
        0xb1754: ('strbeq', 'r6, [r1, #0xc]'),
        0xb1758: ('moveq', 'r0, #1'),
        0xb17e4: ('beq', '#0xb17f0'),
        0xb17f0: ('bl', '#0xa2c48'),
        0xb17fc: ('bl', '#0x32e80'),
        0xb1824: ('bl', '#0xb16ec'),
        0xb1828: ('bl', '#0x312454'),
        0xb182c: ('moveq', 'r4, #1'),
        0xb1834: ('beq', '#0xb17cc'),
        0xb1c54: ('bl', '#0xb172c'),
        0xb1c60: ('beq', '#0xb1c84'),
        0xb1c7c: ('bl', '#0xb1930'),
        0xb1940: ('ldrb', 'r0, [r3, #0xc]'),
        0xb1950: ('beq', '#0xb197c'),
        0xb198c: ('bl', '#0xc1a0c'),
        0xb19a0: ('mov', 'r0, #5'),
        0xb19c4: ('bl', '#0xb4cf0'),
        0xc19ec: ('strb', 'r0, [r1, #0xc]'),
        0xc19fc: ('bl', '#0xb4cf0'),
        0x312454: ('mov', 'r5, r0'),
    }
    for addr, want in expected.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == want, (hex(addr), row, want)
    assert rows[0xf5510]['literal']['u32'] == '0x5ffe0000'
    assert rows[0xf5540]['literal']['u32'] == '0xc14038e4'
    assert rows[0xb193c]['literal']['u32'] == '0xc140116c'
    assert rows[0xc19e4]['literal']['u32'] == '0xc140116c'
    direct = im.branch_candidates([0xb4cf0, 0xb1930, 0xb1c28])
    assert [int(x['vma'], 16) for x in direct['0x000b4cf0']] == [0xb19c4, 0xc19fc]
    assert [int(x['vma'], 16) for x in direct['0x000b1930']] == [0xb1c7c]
    assert [int(x['vma'], 16) for x in direct['0x000b1c28']] == [0x1d260, 0x3fd7e8]
    prior_names = [
        'mode5-entry-causality-190.json',
        'mode5-late-guard-two-pass-199.json',
        'mode5-boot-read-boundary-256-v2.json',
        'mode5-ipl-page-selection-267.json',
    ]
    prior = {}
    import hashlib
    for name in prior_names:
        path = out.parent / name
        assert path.exists(), name
        prior[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    result = {
        'scope': 'current binary decision cutset for §15; direct A32 entrances and bounded local control flow, no physical persistence or exhaustive alias proof',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': prior,
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'direct_entrances': direct,
        'decision': {
            'restore_alone': 'f5508 copies 0x5ffe0000 to RAM block; b0b1c copies +0x1cc to c1401178, but no direct backend call is part of either local body',
            'early_event_guard': 'b1754 writes r6=r4 to c1401178 on early success; prior 175/180/181 establish r4=0 on selected path',
            'late_event_guard': 'b172c can return 1 by the conditional late route after two passes, but transitive byte preservation and runtime predicates are open',
            'preference_router': 'if b1930 reaches b1940 with byte 1 and returns from c1a0c, it sets r0=5 then calls b4cf0 without a gate2 check in this local suffix',
            'selector_router': 'c19ec writes byte 1 only after selector route already chose mode 5; it is not an origin for persisted 1',
            'logical_status': 'neither automatic persistence-to-mode5 nor an exclusive gate2-only route is proven; conditional event/preference path is a third possibility',
        },
        'limits': [
            'Direct branch census excludes indirect calls and computed aliases.',
            'Late guard nested effects, event timing, and concurrent writers are not exhaustively modeled.',
            'The RAM shadow has no established cold-boot persistent source; prior program-path evidence is one-way and conditional.',
            'A call b4cf0(5) is not observed USB enumeration or working PTP.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
