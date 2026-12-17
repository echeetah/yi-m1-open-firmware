#!/usr/bin/env python3
"""Read-only branch-specific base proof for two A32 +0x1cc stores."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'getter': (0x17cc08, 0x17cc14),
    'five_branch': (0x17e0d4, 0x17e108),
    'event_entry': (0x17ebcc, 0x17ebf4),
    'event_store': (0x17ec2c, 0x17ec50),
    'event_helper': (0x17cad8, 0x17cae4),
}

ANCHORS = {
    0x17cc08: ('ldr', 'r4, [pc, #0xb0c]'),
    0x17cc0c: ('ldr', 'r0, [r4, #0x1c4]'),
    0x17cc10: ('mov', 'pc, lr'),
    0x17e0d4: ('bl', '#0x17cc08'),
    0x17e0d8: ('mov', 'r6, #0'),
    0x17e0dc: ('cmp', 'r0, #5'),
    0x17e0e0: ('beq', '#0x17e100'),
    0x17e100: ('str', 'r6, [r4, #0x1cc]'),
    0x17ebcc: ('push', '{r4, r5, r6, lr}'),
    0x17ebd4: ('ldr', 'r4, [pc, #-0x2ec]'),
    0x17ebd8: ('ldr', 'r1, [r4, #0x1a4]'),
    0x17ebe4: ('ldr', 'r0, [r0]'),
    0x17ebf0: ('bne', '#0x17ec2c'),
    0x17ec2c: ('cmp', 'r0, #0xa'),
    0x17ec30: ('bne', '#0x17ec8c'),
    0x17ec34: ('str', 'r6, [r4, #0xac]'),
    0x17ec38: ('bl', '#0x17cad8'),
    0x17ec3c: ('movne', 'r0, #2'),
    0x17ec40: ('cmpne', 'r1, #1'),
    0x17ec44: ('movne', 'r0, #3'),
    0x17ec48: ('cmpne', 'r1, #2'),
    0x17ec4c: ('streq', 'r0, [r4, #0x1cc]'),
    0x17cad8: ('mov', 'r0, #1'),
    0x17cadc: ('cmp', 'r1, #0'),
    0x17cae0: ('mov', 'pc, lr'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    windows = {name: image.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    assert rows[0x17cc08]['literal']['u32'] == '0xc144b78c'
    assert rows[0x17ebd4]['literal']['u32'] == '0xc144b78c'

    # The selected route skips all intervening calls; the helper itself only
    # sets r0/flags. No convention about callee-saved registers is assumed.
    event_path = [0x17ebd4, 0x17ebd8, 0x17ebdc, 0x17ebe0, 0x17ebe4,
                  0x17ebe8, 0x17ebec, 0x17ebf0, 0x17ec2c, 0x17ec30,
                  0x17ec34, 0x17ec38, 0x17ec3c, 0x17ec40, 0x17ec44,
                  0x17ec48, 0x17ec4c]
    assert all(not rows[address]['operands'].startswith('r4,') for address in event_path[1:])
    assert [rows[address]['operands'] for address in event_path if rows[address]['mnemonic'] == 'bl'] == ['#0x17cad8']
    assert all(not rows[address]['operands'].startswith('r4,') for address in (0x17cad8, 0x17cadc, 0x17cae0))

    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-store-triage-218-v3.json'
    old = json.loads(predecessor.read_text())
    unresolved = old['remaining_unresolved_candidates']
    assert len(unresolved) == 39
    assert '0x0017ec4c' in unresolved and '0x0017e100' in unresolved
    direct_incoming = image.branch_candidates([0x17e100, 0x17ec4c])
    assert [row['vma'] for row in direct_incoming['0x0017e100']] == ['0x0017e0e0']
    assert direct_incoming['0x0017ec4c'] == []
    evidence = {
        'scope': 'selected A32 paths from conventional function entry; no runtime or indirect-entry proof',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_218_evidence_sha256': sha(predecessor.read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'direct_incoming_branches': direct_incoming,
        'proven_store': {
            'pc': '0x0017ec4c', 'base': '0xc144b78c', 'target': '0xc144b958',
            'condition': 'entry event word !=11 and ==10; original [base+0x1a4] in {0,1,2}',
            'values': {'0': 1, '1': 2, '2': 3},
            'call_note': 'only intervening BL is 17cad8, whose complete body does not modify r4/r1',
        },
        'selected_branch_only': {
            'pc': '0x0017e100', 'base': '0xc144b78c', 'target': '0xc144b958',
            'condition': '[base+0x1c4]==5 at getter 17cc08; direct branch 17e0e0',
            'value': 0,
            'caveat': 'fallthrough via 17e0e4..17e0fc has calls; its r4 provenance is not classified',
        },
        'remaining_unresolved_candidates': sorted(set(unresolved) - {'0x0017ec4c'}),
        'limits': [
            'The 17e100 store is not removed from unresolved because its fallthrough route was not proved.',
            'No arbitrary computed branch into the middle of these functions is excluded.',
            'Exact A32 +0x1cc stores do not cover bulk copies, aliases, Thumb, DMA, IPL, BootROM.',
            'No physical NVRAM carrier or actual mode-5 selection was observed.',
        ],
    }
    assert len(evidence['remaining_unresolved_candidates']) == 38
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'globally_reclassified': 1, 'selected_path_only': 1,
                      'unresolved': 38}))


if __name__ == '__main__':
    main()
