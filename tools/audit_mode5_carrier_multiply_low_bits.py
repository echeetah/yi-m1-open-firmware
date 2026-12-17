#!/usr/bin/env python3
"""Check one remaining exact A32 +0x1cc store by its value congruence."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x39fcfc, 'mov', 'r7, #1'),
    (0x39fd00, 'mov', 'r1, #0x510'),
    (0x39fd04, 'mul', 'r1, r7, r1'),
    (0x39fd08, 'add', 'r2, sp, r7, lsl #2'),
    (0x39fd18, 'mov', 'r3, #0x3cc'),
    (0x39fd1c, 'mul', 'r3, r7, r3'),
    (0x39fd28, 'sub', 'r3, r3, #0x34'),
    (0x39fd30, 'str', 'r3, [r2, #0x1c0]'),
    (0x39fd34, 'str', 'r6, [r2, #0x210]'),
    (0x39fd38, 'str', 'r3, [r2, #0x1cc]'),
    (0x39fd48, 'bl', '#0x360054'),
    (0x39fd4c, 'blt', '#0x39fd00'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        rows.append(row)
    # The complete span between defining r3 and the target store has no other
    # instruction that writes r3; retain all bytes so this can be reviewed.
    defining_span = im.disasm(0x39fd18, 0x39fd3c)
    assert [x['vma'] for x in defining_span if x['mnemonic'] in ('mul', 'sub') and x['operands'].startswith('r3,')] == [
        '0x0039fd1c', '0x0039fd28'
    ]
    assert 0x3cc % 4 == 0 and 0x34 % 4 == 0
    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-callee-preserved-base-225-v2.json'
    before = json.loads(predecessor.read_text())
    candidates = before['value_not_excluded_and_base_unresolved_after']
    assert len(candidates) == 22 and '0x0039fd38' in candidates
    remaining = [x for x in candidates if x != '0x0039fd38']
    evidence = {
        'scope': 'Value at one exact A32 [base,+0x1cc] store; arbitrary runtime loop index r7',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_225_evidence_sha256': sha(predecessor.read_bytes()),
        'anchors': rows,
        'defining_span': defining_span,
        'symbolic_value': 'r3 = (0x3cc * r7 - 0x34) mod 2^32; r3 mod 4 = 0 for every r7',
        'target_store': '0x0039fd38',
        'value_byte_one_excluded': True,
        'base_expression_at_store': 'sp + (r7 << 2), with +0x1cc destination offset',
        'base_unresolved_count_unchanged': 35,
        'value_not_excluded_and_base_unresolved_after': remaining,
        'limits': [
            'This excludes byte value 1 from only the exact STR at 0x39fd38.',
            'No claim is made about other writes or bulk/alias stores to the carrier.',
            'The stack-relative destination is noted, but its runtime address was not measured.',
            'A complete persistent-carrier writer census and mode-5 boot proof remain open.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'remaining_value_possible': len(remaining)}))


if __name__ == '__main__':
    main()
