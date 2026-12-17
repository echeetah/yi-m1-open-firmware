#!/usr/bin/env python3
"""Trace two formerly dynamic table indices to caller stack records."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2b56dc, 'mov', 'r4, #1'),
    (0x2b56ec, 'add', 'r2, sp, #0x3c'),
    (0x2b56f0, 'stm', 'r2, {r0, r1, r4}'),
    (0x2b5710, 'add', 'r0, sp, #0x34'),
    (0x2b5714, 'bl', '#0x2b61b8'),
    (0x2b5728, 'bl', '#0x198eec'),
    (0x2b5734, 'add', 'r2, sp, #0x28'),
    (0x2b5738, 'stm', 'r2, {r0, r1, r4}'),
    (0x2b573c, 'add', 'r0, sp, #0x20'),
    (0x2b5740, 'bl', '#0x2b61b8'),
    (0x2b61c4, 'mov', 'r6, r0'),
    (0x2b61c8, 'ldr', 'r0, [r6, #0x10]'),
    (0x2b61d0, 'cmp', 'r0, #1'),
    (0x2b61d4, 'moveq', 'r5, #0x20000000'),
    (0x2b61f8, 'ldr', 'r0, [r6, #0xc]'),
    (0x2b6200, 'bne', '#0x2b6378'),
    (0x2b62a8, 'ldr', 'r2, [r6, #8]'),
    (0x2b62b0, 'cmp', 'r2, #2'),
    (0x2b62b4, 'bne', '#0x2b62e0'),
    (0x2b62d0, 'ldr', 'r1, [r6, #0x10]'),
    (0x2b62d8, 'bl', '#0x254050'),
    (0x2b6378, 'ldr', 'r1, [r6, #0x10]'),
    (0x2b637c, 'ldr', 'r2, [r6, #8]'),
    (0x2b6384, 'cmp', 'r2, #2'),
    (0x2b6388, 'bne', '#0x2b6394'),
    (0x2b638c, 'bl', '#0x254050'),
    (0x2b63e8, 'pop', '{r4, r5, r6, r7, pc}'),
    (0x2530e4, 'mov', 'r4, r0'),
    (0x2530e8, 'mov', 'r1, #0x21'),
    (0x2530ec, 'bl', '#0x18df70'),
    (0x25314c, 'pop', '{r4, pc}'),
    (0x256d48, 'mov', 'r4, r1'),
    (0x2570bc, 'pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    (0x198eec, 'push', '{r1, r4, r5, r6, r7, sl, lr}'),
    (0x198f08, 'pophs', '{r1, r4, r5, r6, r7, sl, pc}'),
    (0x198f24, 'pop', '{r1, r4, r5, r6, r7, sl, pc}'),
    (0x198f8c, 'pop', '{r1, r4, r5, r6, r7, sl, pc}'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    callers = im.branch_candidates([0x2b61b8, 0x254050])
    assert [int(x['vma'], 16) for x in callers['0x002b61b8']] == [0x2b5714, 0x2b5740]
    assert [0x2b62d8, 0x2b638c] == [int(x['vma'], 16) for x in callers['0x00254050']
                                    if int(x['vma'], 16) in (0x2b62d8, 0x2b638c)]
    first_build = im.disasm(0x2b56dc, 0x2b5718)
    second_build = im.disasm(0x2b572c, 0x2b5744)
    assert not any(x['mnemonic'] in ('bl', 'blx') for x in first_build[4:-1])
    assert not any(x['mnemonic'] in ('bl', 'blx') for x in second_build[:-1])
    callee = im.disasm(0x2b61b8, 0x2b6390)
    direct_r6_stores = [x for x in callee if x['mnemonic'].startswith(('str', 'stm')) and
                        ('[r6' in x['operands'] or x['operands'].startswith('r6,'))]
    direct_r6_redefs = [x for x in callee if x['operands'].startswith('r6,') and
                       x['mnemonic'] not in ('str', 'cmp', 'tst')]
    assert not direct_r6_stores
    assert [x['vma'] for x in direct_r6_redefs] == ['0x002b61c4']
    # The first caller stack record is {type=2, branch=1, index=1}; the second
    # is {type=2, branch=0, index=1}.  The branch predicates above select the
    # matching downstream call, assuming ordinary returns from callees.
    assert im.disasm(0x2b56e0, 0x2b56f4)[-1]['operands'] == 'r2, {r0, r1, r4}'
    assert im.disasm(0x2b572c, 0x2b573c)[-1]['operands'] == 'r2, {r0, r1, r4}'
    assert im.u32(0x2ad7e4) == 0x3020000c
    assert im.disasm(0x2b61e0, 0x2b61e8)[-1]['operands'] == '#0x2b46b4'
    assert im.disasm(0x2b61e8, 0x2b61f0)[-1]['operands'] == '#0x2ad908'
    assert im.disasm(0x2b61f0, 0x2b61f8)[-1]['operands'] == '#0x2530e0'
    assert im.disasm(0x2b62b8, 0x2b62c0)[-1]['operands'] == '#0x24df24'
    assert im.disasm(0x2b625c, 0x2b6264)[-1]['operands'] == '#0x256d3c'
    assert im.disasm(0x2b61b8, 0x2b61c0)[-1]['operands'] == 'sp, sp, #0x314'
    scratch = im.disasm(0x2530e0, 0x253150)
    scratch2 = im.disasm(0x256d3c, 0x2570c0)
    assert all('#0x70' not in x['operands'] for x in scratch if x['mnemonic'].startswith('str'))
    assert all('#0x70' not in x['operands'] for x in scratch2 if x['mnemonic'].startswith('str'))
    # Max shown +0x6c word store ends at callee SP+0x300, below the caller SP.
    assert any(x['operands'] == 'r0, [r4, #0x6c]' for x in scratch if x['mnemonic']=='str')
    assert any(x['operands'] == 'r1, [r4, #0x6c]' for x in scratch2 if x['mnemonic']=='str')
    nested_calls = [x for x in callee if x['mnemonic'] in ('bl', 'blx') and int(x['vma'], 16) < 0x2b638c]
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-indexed-register-stores-231.json'
    assert prior.exists()
    evidence = {
        'scope': 'Caller stack records for two 0x254050 table-index uses through 0x2b61b8',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_231_evidence_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'direct_a32_callers': callers,
        'caller_record_1': {'callee_arg': 'sp+0x34', 'index_field': 'sp+0x44', 'field_value_at_build': 1},
        'caller_record_2': {'callee_arg': 'sp+0x20', 'index_field': 'sp+0x30', 'field_value_at_build': 1},
        'callee_entry_reads_before_calls': im.disasm(0x2b61b8, 0x2b61e4),
        'callee_direct_stores_through_r6': direct_r6_stores,
        'callee_r6_definitions': direct_r6_redefs,
        'nested_calls_before_later_index_read': nested_calls,
        'normal_direct_path_result': 'Both records contain index 1 at 0x2b61b8 entry; shown normal branches select 0x2b62d8 and 0x2b638c with index 1, if the private caller stack records are not asynchronously modified.',
        'ordinary_callee_effect_checks': {
            'record_fields': 'caller SP+0x44 and caller SP+0x30',
            'callee_sp': 'caller SP-0x328',
            'scratch_start': 'callee SP+0x290 = caller SP-0x98',
            'scratch_writes_end_below_caller_sp': True,
            'early_call_to_0x2b46b4': '0x408e88 routes to direct 0x30170004/08 MMIO stores',
            'early_call_to_0x2ad908': 'direct 0x3020000c/0x3020010c MMIO stores',
            'callee_to_0x2530e0_and_0x256d3c': 'writes to callee scratch, at most base+0x6c word store',
            'later_call_to_0x24df24': 'direct 0x30002060/0x30180028 MMIO stores',
        },
        'limits': [
            'Asynchronous writes to parent stack or undocumented aliases are not globally excluded.',
            'This supports two additional bounded normal direct paths, not all possible runtime entries.',
            'Indirect/Thumb call paths and runtime table mutation are not covered.',
            'No firmware or camera code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'stack_record_entry_indices': [1, 1]}))


if __name__ == '__main__':
    main()
