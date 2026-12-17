#!/usr/bin/env python3
"""Read-only proof of two non-carrier +0x1cc stores in canonical A32 text."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


CASES = {
    'list_head': {
        'window': (0x1d3d04, 0x1d3d30),
        'literal_pc': 0x1d3d08, 'base_register': capstone.arm.ARM_REG_R5,
        'store_pc': 0x1d3d28, 'base': 0xc14545ac, 'target': 0xc1454778,
    },
    'register_block': {
        'window': (0x241b18, 0x241bec),
        'literal_pc': 0x241b28, 'base_register': capstone.arm.ARM_REG_R3,
        'store_pc': 0x241be4, 'base': 0x3010000c, 'target': 0x301001d8,
    },
}

ANCHORS = {
    0x1d3d04: ('push', '{r4, r5, lr}'),
    0x1d3d08: ('ldr', 'r5, [pc, #0x210]'),
    0x1d3d20: ('add', 'r0, r5, #0x1cc'),
    0x1d3d24: ('str', 'r0, [r5, #0x1d0]'),
    0x1d3d28: ('str', 'r0, [r5, #0x1cc]'),
    0x241b18: ('push', '{r4, r5, r6, r7, lr}'),
    0x241b28: ('ldr', 'r3, [pc, #0x5a4]'),
    0x241b88: ('cmpne', 'r6, ip'),
    0x241ba4: ('bne', '#0x241c2c'),
    0x241bd4: ('str', 'r0, [r3, #0x1d0]'),
    0x241bd8: ('ldr', 'r0, [r3, #0x3c]'),
    0x241be4: ('str', 'r0, [r3, #0x1cc]'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    disassembly = {}
    for name, case in CASES.items():
        start, end = case['window']
        rows = image.disasm(start, end)
        disassembly[name] = rows
        index = {int(row['vma'], 16): row for row in rows}
        assert index[case['literal_pc']]['literal']['u32'] == f"0x{case['base']:08x}"
        assert case['base'] + 0x1cc == case['target']
        for address, expected in ANCHORS.items():
            if address in index:
                row = index[address]
                assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        md.detail = True
        changes = []
        calls = []
        for address in range(case['literal_pc'], case['store_pc'] + 4, 4):
            ins = next(md.disasm(image.read(address, 4), address))
            _, writes = ins.regs_access()
            if case['base_register'] in writes:
                changes.append(address)
            if ins.mnemonic.startswith('bl'):
                calls.append(address)
        assert changes == [case['literal_pc']], (name, changes)
        assert calls == [], (name, calls)
        case['base_register_writes_from_literal_through_store'] = [f'0x{x:08x}' for x in changes]
        case['calls_from_literal_through_store'] = calls
        incoming = image.branch_candidates(range(case['literal_pc'], case['store_pc'] + 4, 4))
        foreign = [(row['vma'], target) for target, rows2 in incoming.items() for row in rows2
                   if not (case['window'][0] <= int(row['vma'], 16) < case['window'][1])]
        assert foreign == [], (name, foreign)
        case['external_direct_branches_into_proven_span'] = foreign
        case['span_sha256'] = sha(image.read(case['literal_pc'], case['store_pc'] + 4 - case['literal_pc']))

    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-branch-bases-219.json'
    prior = json.loads(predecessor.read_text())
    unresolved = prior['remaining_unresolved_candidates']
    assert len(unresolved) == 38
    removed = {f"0x{case['store_pc']:08x}" for case in CASES.values()}
    assert removed <= set(unresolved)
    remaining = sorted(set(unresolved) - removed)
    assert len(remaining) == 36
    evidence = {
        'scope': 'ordinary function entry and direct A32 control flow in canonical text; no arbitrary indirect mid-function jump',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_219_evidence_sha256': sha(predecessor.read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'cases': CASES,
        'windows': disassembly,
        'remaining_unresolved_candidates': remaining,
        'limits': [
            'The two stores are excluded only from the exact A32 immediate +0x1cc candidate census.',
            'Unmodelled computed branches into the middle of code and modifications outside the checked spans are not ruled out.',
            'No NAND/NVRAM source, shadow byte value, guard survival or backend-5 execution is inferred.',
        ],
    }
    # Convert Capstone register constants to JSON-safe primitive integers.
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'reclassified': len(removed), 'unresolved': len(remaining)}))


if __name__ == '__main__':
    main()
