#!/usr/bin/env python3
"""Read-only value filter for unresolved A32 +0x1cc store candidates."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


# These are value proofs only. Their base addresses remain unresolved.
CASES = [
    (0x17e4c8, 0x17e4cc, 'r0', 'mvnne', 'r0, #0', 0xffffffff),
    (0x17ee54, 0x17ee5c, 'r0', 'mov', 'r0, #5', 5),
    (0x17eea4, 0x17eea8, 'r0', 'mov', 'r0, #6', 6),
    (0x182ac8, 0x182acc, 'r0', 'mov', 'r0, #5', 5),
    (0x182bec, 0x182bf4, 'r0', 'mov', 'r0, #5', 5),
    (0x182c40, 0x182c48, 'r0', 'mov', 'r0, #5', 5),
    (0x182d24, 0x182d2c, 'r0', 'mov', 'r0, #5', 5),
    (0x182e3c, 0x182e44, 'r0', 'mov', 'r0, #5', 5),
    (0x184120, 0x184124, 'r0', 'mvn', 'r0, #0', 0xffffffff),
    (0x2d5584, 0x2d55a4, 'r0', 'mov', 'r0, #0', 0),
    (0x42503c, 0x425088, 'r5', 'mov', 'r5, #0', 0),
]

EXTRA_ANCHORS = {
    0x17e4c0: ('cmp', 'r0, #0'),
    0x17e4c4: ('strne', 'fp, [r6, #0x1c4]'),
    0x17e4cc: ('strne', 'r0, [r6, #0x1cc]'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-direct-bases-220.json'
    prior = json.loads(predecessor.read_text())
    unresolved = set(prior['remaining_unresolved_candidates'])
    assert len(unresolved) == 36
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    targets = sorted({address for setter, store, *_ in CASES for address in range(setter + 4, store + 4, 4)})
    branch_map = image.branch_candidates(targets)
    cases = []
    for setter, store, register, mnemonic, operands, value in CASES:
        assert f'0x{store:08x}' in unresolved
        rows = image.disasm(setter, store + 4)
        assert (rows[0]['mnemonic'], rows[0]['operands']) == (mnemonic, operands)
        assert rows[-1]['mnemonic'].startswith('str')
        assert rows[-1]['operands'].startswith(register + ', [')
        assert rows[-1]['operands'].endswith(', #0x1cc]')
        reg_id = getattr(capstone.arm, 'ARM_REG_' + register.upper())
        intermediate_writes = []
        intermediate_calls = []
        for address in range(setter + 4, store, 4):
            ins = next(md.disasm(image.read(address, 4), address))
            if reg_id in ins.regs_access()[1]:
                intermediate_writes.append(f'0x{address:08x}')
            if ins.mnemonic.startswith('bl'):
                intermediate_calls.append(f'0x{address:08x}')
        assert intermediate_writes == [] and intermediate_calls == []
        foreign = [(row['vma'], target) for target in (f'0x{address:08x}' for address in range(setter + 4, store + 4, 4))
                   for row in branch_map[target] if not (setter <= int(row['vma'], 16) <= store)]
        assert foreign == [], (hex(store), foreign)
        byte_values = list(value.to_bytes(4, 'little'))
        assert 1 not in byte_values
        cases.append({
            'setter_pc': f'0x{setter:08x}', 'store_pc': f'0x{store:08x}',
            'register': register, 'word_value_if_store_executes': f'0x{value:08x}',
            'little_endian_bytes': byte_values,
            'intermediate_register_writes': intermediate_writes,
            'intermediate_calls': intermediate_calls,
            'external_direct_branches_after_setter': foreign,
            'window': rows,
        })
    special = {int(row['vma'], 16): row for row in image.disasm(0x17e4c0, 0x17e4d0)}
    for address, expected in EXTRA_ANCHORS.items():
        assert (special[address]['mnemonic'], special[address]['operands']) == expected
    # CMP flags are still active at both conditional instructions; STRNE does
    # not set condition flags. Thus execution of the latter implies MVNNE ran.
    assert special[0x17e4c8]['mnemonic'] == 'mvnne'
    no_one = {case['store_pc'] for case in cases}
    assert len(no_one) == 11 and len(unresolved - no_one) == 25
    evidence = {
        'scope': 'value-only filter for 11 exact A32 immediate +0x1cc stores, ordinary direct-entry CFG',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_220_evidence_sha256': sha(predecessor.read_bytes()),
        'conditional_flags_window': list(special.values()),
        'cases': cases,
        'unresolved_base_count_unchanged': 36,
        'unresolved_possible_byte_one_by_this_value_filter': sorted(unresolved - no_one),
        'limits': [
            'The base address of each store remains unresolved; this proves only that its visible word lacks byte 0x01.',
            'Arbitrary computed mid-span branches, exceptions, self-modifying code and asynchronous RAM mutations are not modeled.',
            'The remaining 25 are not demonstrated writers of 1; their value or base is simply not excluded here.',
            'This does not cover bulk copies, STM, Thumb, IPL/BootROM or the physical carrier.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'value_excluded': len(no_one),
                      'base_unresolved': 36, 'possible_one_not_excluded': 25}))


if __name__ == '__main__':
    main()
