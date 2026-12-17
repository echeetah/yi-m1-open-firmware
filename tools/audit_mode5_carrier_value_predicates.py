#!/usr/bin/env python3
"""Read-only proof for two more +0x1cc stores that cannot write byte 1."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-store-values-223.json'
    prior = json.loads(predecessor.read_text())
    remaining = set(prior['unresolved_possible_byte_one_by_this_value_filter'])
    assert len(remaining) == 25
    selected = {'0x001843e4', '0x00424ac8'}
    assert selected <= remaining

    zero = image.disasm(0x1843dc, 0x1843e8)
    assert [(x['mnemonic'], x['operands']) for x in zero] == [
        ('ldr', 'r1, [r4, #0x1c8]'),
        ('cmp', 'r1, #0'),
        ('streq', 'r1, [r4, #0x1cc]'),
    ]
    zero_incoming = image.branch_candidates([0x1843e4])['0x001843e4']
    assert zero_incoming == []

    shift = image.disasm(0x4249d8, 0x4249e0)
    assert [(x['mnemonic'], x['operands']) for x in shift] == [
        ('lsl', 'sl, r2, #0x1a'),
        ('lsr', 'sl, sl, #0x18'),
    ]
    store = image.disasm(0x424ac8, 0x424acc)[0]
    assert (store['mnemonic'], store['operands']) == ('str', 'sl, [r4, #0x1cc]')
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    between = []
    for address in range(0x4249e0, 0x424ac8, 4):
        ins = next(md.disasm(image.read(address, 4), address))
        if capstone.arm.ARM_REG_R10 in ins.regs_access()[1] or ins.mnemonic.startswith('bl'):
            between.append({'pc': f'0x{address:08x}', 'instruction': f'{ins.mnemonic} {ins.op_str}'})
    assert between == []
    targets = list(range(0x4249dc, 0x424acc, 4))
    branches = image.branch_candidates(targets)
    foreign = [row['vma'] + '->' + target for target, rows in branches.items()
               for row in rows if not 0x4249d8 <= int(row['vma'], 16) < 0x424ac8]
    assert foreign == []
    possible_values = sorted({((word << 26) & 0xffffffff) >> 24
                              for word in range(256)})
    assert possible_values == list(range(0, 256, 4))
    assert all(1 not in v.to_bytes(4, 'little') for v in possible_values)
    after = remaining - selected
    assert len(after) == 23
    evidence = {
        'scope': 'value-only predicate/bit-slice exclusions on ordinary direct-entry A32 paths',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_223_evidence_sha256': sha(predecessor.read_bytes()),
        'conditional_zero_case': {
            'window': zero,
            'incoming_direct_branches_to_store': zero_incoming,
            'reason': 'STREQ is adjacent to CMP r1,#0; if the store executes, r1 is zero.',
        },
        'shift_case': {
            'setter_window': shift,
            'store': store,
            'intervening_sl_writes_or_calls': between,
            'foreign_direct_branches_after_first_setter': foreign,
            'value_formula': '((r2 << 26) & 0xffffffff) >> 24 == (r2 & 63) << 2',
            'possible_values': possible_values,
        },
        'base_unresolved_count_unchanged': 36,
        'value_excluded_count_cumulative': 13,
        'remaining_possible_byte_one_by_value_filter': sorted(after),
        'limits': [
            'Base addresses of these two stores remain unresolved; this is only a value exclusion.',
            'The scan covers direct aligned A32 branch encodings, not computed branches or arbitrary PC injection.',
            'The remaining 23 are not proven writers; their addresses and values are still open.',
            'Bulk copies, STM, Thumb, IPL/BootROM, DMA, physical carrier and runtime guards are not settled.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'new_value_exclusions': 2,
                      'cumulative_value_exclusions': 13, 'remaining_by_value': 23}))


if __name__ == '__main__':
    main()
