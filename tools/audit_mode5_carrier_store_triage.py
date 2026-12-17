#!/usr/bin/env python3
"""Read-only triage of exact A32 +0x1cc stores against carrier c14038e4."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, BASES, sha


WINDOWS = {
    'known_config_zero': (0xb0778, 0xb07b4),
    'other_struct_direct': (0x180d14, 0x180d34),
    'other_struct_branch_a': (0x17e4d8, 0x17e4f0),
    'other_struct_branch_b': (0x17e568, 0x17e580),
    'separate_register_block': (0x240c7c, 0x240c98),
}

ANCHORS = {
    0xb0778: ('ldr', 'r6, [pc, #-0xac8]'),
    0xb07a0: ('mov', 'r0, #0'),
    0xb07ac: ('strb', 'r0, [r6, #0x1cc]'),
    0x180d18: ('ldr', 'r0, [pc, #0x63c]'),
    0x180d1c: ('mvn', 'r1, #0'),
    0x180d20: ('str', 'r1, [r0, #0x1cc]'),
    0x17e4dc: ('ldr', 'r6, [pc, #0x40c]'),
    0x17e4e0: ('ldr', 'r5, [r6, #0x1c4]'),
    0x17e4e8: ('cmp', 'r5, #1'),
    0x17e4ec: ('bne', '#0x17e568'),
    0x17e568: ('cmp', 'r5, #0'),
    0x17e56c: ('bne', '#0x17e73c'),
    0x17e578: ('mvn', 'r0, #0'),
    0x17e57c: ('str', 'r0, [r6, #0x1cc]'),
    0x240c7c: ('ldr', 'r1, [pc, #0x48]'),
    0x240c80: ('ldr', 'r0, [r1, #0x1cc]'),
    0x240c84: ('ldr', 'r2, [pc, #0x44]'),
    0x240c88: ('and', 'r0, r0, r2'),
    0x240c8c: ('orr', 'r0, r0, #0x200000'),
    0x240c90: ('str', 'r0, [r1, #0x1cc]'),
}

LITERALS = {
    0xb0778: '0xc14038e4',
    0x180d18: '0xc144b78c',
    0x17e4dc: '0xc144b78c',
    0x240c7c: '0x300f0660',
    0x240c84: '0xc0003fff',
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    windows = {name: im.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    for address, expected in LITERALS.items():
        assert rows[address]['literal']['u32'] == expected
    selected_r6_path = windows['other_struct_branch_a'][2:] + windows['other_struct_branch_b']
    assert all(not row['operands'].startswith('r6,') for row in selected_r6_path)
    predecessor = Path(__file__).resolve().parent.parent / 'evidence/mode5-writer-xrefs-170.json'
    prior = json.loads(predecessor.read_text())
    blob = im.blobs['text']
    base = BASES['text']
    patterns = {0x058001cc, 0x05a001cc, 0x05c001cc, 0x05e001cc}
    candidates = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        if (word & 0x0ff00fff) in patterns:
            candidates.append(im.disasm(base + off, base + off + 4)[0])
    assert len(candidates) == 61
    assert [(r['vma'], r['bytes_hex']) for r in candidates] == [
        (r['vma'], r['bytes_hex']) for r in prior['all_a32_direct_word_or_byte_stores_plus_0x1cc']]
    stack = [r['vma'] for r in candidates if '[sp, #0x1cc]' in r['operands']]
    assert len(stack) == 16
    known_zero = ['0x000b07ac', '0x000b0b0c', '0x000f4f1c']
    other_bases = {
        '0x00180d20': {'base': '0xc144b78c', 'target': '0xc144b958', 'value': '0xffffffff'},
        '0x0017e57c': {'base': '0xc144b78c', 'target': '0xc144b958', 'value': '0xffffffff',
                       'condition': 'entered 17e4dc and [base+0x1c4]==0'},
        '0x00240c90': {'base': '0x300f0660', 'target': '0x300f082c',
                       'value': 'old_word_and_0xc0003fff_or_0x200000'},
    }
    candidate_vmas = {r['vma'] for r in candidates}
    assert set(known_zero) | set(other_bases) | set(stack) <= candidate_vmas
    unresolved = sorted(candidate_vmas - set(known_zero) - set(other_bases) - set(stack))
    assert len(unresolved) == 39
    evidence = {
        'scope': 'exact aligned A32 STR/STRB immediate +0x1cc candidates only; not full carrier writer census',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_170_evidence_sha256': sha(predecessor.read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'candidate_count': len(candidates),
        'stack_relative_candidates': stack,
        'confirmed_config_zero_candidates': known_zero,
        'newly_resolved_other_base_candidates': other_bases,
        'remaining_unresolved_candidates': unresolved,
        'limits': [
            '39 candidate store bases remain unresolved; stack-relative stores require an ordinary non-aliased stack assumption to exclude the carrier.',
            'The 17e57c target is proved only on the selected branch with r5=0; other paths through that function are not classified here.',
            'This census misses bulk copies, computed addresses, indirect aliases, Thumb, DMA and code outside canonical text.',
            'No nonzero source in 5ffe01cc, NAND persistence or actual mode-5 execution was observed.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'candidates': len(candidates), 'new_resolved': len(other_bases),
                      'unresolved': len(unresolved)}))


if __name__ == '__main__':
    main()
