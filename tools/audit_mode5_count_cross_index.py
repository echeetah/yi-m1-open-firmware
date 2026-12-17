#!/usr/bin/env python3
"""Bounded static proof of an output-array alias to the other entry's count byte."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x9c5b4, 'mov', 'r0, #0'),
    (0x9c5b8, 'bl', '#0x9ce74'),
    (0x9c5c0, 'str', 'r0, [sp, #0xf4]'),
    (0x9c5c4, 'bl', '#0x9ccf8'),
    (0x9c5c8, 'bne', '#0x9c5d8'),
    (0x9c5cc, 'mov', 'r0, #1'),
    (0x9c5d0, 'bl', '#0x9ce74'),
    (0x9c5d4, 'str', 'r0, [sp, #0xf4]'),
    (0x9ca68, 'add', 'r0, sp, #0x1c'),
    (0x9ca6c, 'bl', '#0xfe23c'),
    (0xfe248, 'mov', 'r4, r0'),
    (0x9ce74, 'push', '{r4, lr}'),
    (0x9ce7c, 'ldrb', 'r3, [r2, #0xaf]'),
    (0x9ce80, 'cmp', 'r3, #1'),
    (0x9ce84, 'cmpeq', 'r0, #1'),
    (0x9ce88, 'mov', 'r0, #4'),
    (0x9ce8c, 'bne', '#0x9ceec'),
    (0x9cebc, 'moveq', 'r0, #6'),
    (0x9cec4, 'bl', '#0x86c3c'),
    (0x9cedc, 'bl', '#0x86bdc'),
    (0x9cee0, 'bl', '#0x88cf4'),
    (0x9cee8, 'mov', 'r0, #4'),
    (0x9ceec, 'cmp', 'r0, #4'),
    (0x9cef0, 'movlt', 'r0, #4'),
    (0x86c3c, 'str', 'lr, [sp, #-4]!'),
    (0x86c40, 'bl', '#0x86bdc'),
    (0x86c44, 'b', '#0x13d5c'),
    (0x13d5c, 'cmp', 'r0, #0'),
    (0x13d60, 'movne', 'r0, #1'),
    (0x86be0, 'ldrb', 'r1, [r2, #0x31]'),
    (0x86c34, 'ldrls', 'r0, [pc, #0x964]'),
    (0x86c38, 'b', '#0x72b58'),
    (0x72b58, 'movhi', 'r0, #0'),
    (0x701a0, 'ldrbls', 'r0, [r0, r1]'),
    (0x88cf4, 'subs', 'r1, r0, #3'),
    (0x88cf8, 'subs', 'r1, r1, #3'),
    (0x88cfc, 'bls', '#0x88d20'),
    (0x88d00, 'subs', 'r1, r1, #3'),
    (0x88d04, 'subs', 'r1, r1, #3'),
    (0x88d08, 'ldrls', 'r1, [pc, #0x5a8]'),
    (0x88d0c, 'ldrbls', 'r0, [r0, r1]'),
    (0x88d10, 'bxls', 'lr'),
    (0x88d14, 'subs', 'r1, r1, #2'),
    (0x88d18, 'cmp', 'r1, #2'),
    (0x88d1c, 'movhi', 'r0, #4'),
    (0x88d20, 'movls', 'r0, #6'),
    (0x2e29a4, 'mov', 'r1, r0'),
    (0x2e29a8, 'mov', 'r0, #0'),
    (0x2e29ac, 'b', '#0x2e29b0'),
    (0x2e29b0, 'ldr', 'r3, [pc, #-0x1f4]'),
    (0x2e29b4, 'ldr', 'r2, [pc, #-0x1f4]'),
    (0x2e29b8, 'mla', 'r0, r3, r0, r2'),
    (0x2e29bc, 'ldrb', 'r1, [r1]'),
    (0x2e29c0, 'strb', 'r1, [r0, #0x10]'),
    (0x2e29cc, 'ldr', 'r2, [pc, #-0x210]'),
    (0x2e29d0, 'ldr', 'r1, [pc, #-0x210]'),
    (0x2e29d4, 'mla', 'r0, r2, r0, r1'),
    (0x2e29d8, 'ldrb', 'r0, [r0, #0x10]'),
    (0x2e29e0, 'moveq', 'r0, #2'),
    (0xfe2b0, 'ldr', 'r0, [r4, #0xd0]!'),
    (0xfe2c0, 'ldr', 'r0, [r4, #8]!'),
    (0xfe2c4, 'strb', 'r0, [sp, #0xb4]'),
    (0xfe2c8, 'add', 'r0, sp, #0xb4'),
    (0xfe2cc, 'bl', '#0x2e29a4'),
    (0xfe2d0, 'ldr', 'r0, [r4], #-0xd8'),
    (0xfe2d4, 'cmp', 'r0, #5'),
    (0x2dcf48, 'bl', '#0x2e29cc'),
    (0x2dcf4c, 'cmp', 'r0, #5'),
    (0x2dcf50, 'movge', 'r4, #0'),
    (0x2dcf54, 'bge', '#0x2dcfac'),
    (0x2dcf98, 'mov', 'r1, r7'),
    (0x2dcfa0, 'bl', '#0x2e298c'),
    (0x2dcfa4, 'str', 'r0, [r6, r7, lsl #2]'),
    (0x2dcfac, 'lsr', 'r7, r4, #0x10'),
    (0x2dcfb4, 'bl', '#0x2e29cc'),
    (0x2dcfbc, 'cmp', 'r7, r0, lsr #16'),
    (0x2dcfc0, 'blo', '#0x2dcf98'),
    (0x2e298c, 'ldr', 'r3, [pc, #0x6b0]'),
    (0x2e2990, 'ldr', 'r2, [pc, #0x6a8]'),
    (0x2e2994, 'mla', 'r0, r3, r0, r2'),
    (0x2e2998, 'add', 'r0, r0, r1, lsl #2'),
    (0x2e299c, 'ldr', 'r0, [r0, #0x19c]'),
]


def sub_flags(a, b):
    result = (a - b) & 0xffffffff
    carry = a >= b
    return result, carry, result == 0


def selector_count(value, table):
    """Model only the audited 0x88cf4..0x88d24 flags/branches, not firmware execution."""
    r1, _, _ = sub_flags(value, 3)
    r1, carry, zero = sub_flags(r1, 3)
    if not carry or zero:
        return 6
    r1, _, _ = sub_flags(r1, 3)
    r1, carry, zero = sub_flags(r1, 3)
    if not carry or zero:
        return table[value]
    r1, _, _ = sub_flags(r1, 2)
    _, carry, zero = sub_flags(r1, 2)
    return 4 if carry and not zero else 6


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, mnemonic, operands in ANCHORS:
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    for a, v in ((0x2e29b0, 0x79c), (0x2e29b4, 0xc145c898),
                 (0x2e29cc, 0x79c), (0x2e29d0, 0xc145c898),
                 (0x2e298c, 0x58c), (0x2e2990, 0xc145dcc8)):
        assert int(im.disasm(a, a + 4)[0]['literal']['u32'], 16) == v
    assert int(im.disasm(0x88d08, 0x88d0c)[0]['literal']['u32'], 16) == 0x52f9a0
    assert int(im.disasm(0x86c34, 0x86c38)[0]['literal']['u32'], 16) == 0x52f8e8
    table = im.read(0x52f9a0, 256)
    mode_map = {raw: im.read(0x52f8e8 + raw, 1)[0] for raw in range(0x1c, 0x25)}
    assert mode_map == {0x1c: 7, 0x1d: 4, 0x1e: 8, 0x1f: 10,
                        0x20: 11, 0x21: 12, 0x22: 14, 0x23: 16, 0x24: 15}
    outputs = {n: selector_count(n, table) for n in range(256)}
    cases = {output: [n for n, actual in outputs.items() if actual == output]
             for output in sorted(set(outputs.values()))}
    assert set(cases) == {4, 6, 8, 10}
    assert cases[8] == [11]
    assert cases[10] == [9, 10, 12]
    assert max(outputs.values()) == 10
    assert not [x for x in im.disasm(0x9c5d8, 0x9ca68)
                if x['mnemonic'].startswith(('str', 'stm')) and '[sp, #0xf4]' in x['operands']]
    calls = im.branch_candidates([0x2e29a4, 0x2e29b0, 0xfe23c])
    assert [x['vma'] for x in calls['0x002e29a4']] == ['0x000fe2cc']
    assert [x['vma'] for x in calls['0x002e29b0']] == ['0x002e29ac']
    assert [x['vma'] for x in calls['0x000fe23c']] == ['0x0009ca6c']

    base = 0xc145c898
    stride = 0x79c
    count = {i: base + stride*i + 0x10 for i in (0, 1)}
    output = {i: base + stride*(i + 1) - 0x204 for i in (0, 1)}
    aliases = []
    for producer in (0, 1):
        for target in (0, 1):
            delta = count[target] - output[producer]
            hit = delta >= 0 and delta <= 0x3fb and delta % 4 == 0
            aliases.append({
                'producer_index': producer, 'target_count_index': target,
                'output_base': f'0x{output[producer]:08x}',
                'count_byte': f'0x{count[target]:08x}',
                'delta': delta, 'indexed_word_store_hit': hit,
                'loop_index': delta//4 if hit else None,
            })
    hits = [x for x in aliases if x['indexed_word_store_hit']]
    assert [(x['producer_index'], x['target_count_index'], x['loop_index'])
            for x in hits] == [(0, 1, 133)]
    source = 0xc145dcc8 + 0x19c + 133*4
    assert source == 0xc145e078
    evidence = {
        'scope': 'Direct setter and output-array store aliases for two count bytes; no whole-program writer census',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'direct_branch_candidates': calls,
        'bounded_direct_initializer': {
            'stack_slot': '[sp+0xf4] in 0x9c56c',
            'helper_0x88cf4_for_all_byte_inputs': {str(k): v for k, v in cases.items()},
            '0x86bdc_mode_byte_table': {f'0x{k:02x}': v for k, v in mode_map.items()},
            'helper_maximum': max(outputs.values()),
            '0x9ce74_other_direct_returns': [4, 6],
            '0xfe2cc_setter_index': 0,
            'caveat': 'Later indirect or aliased writes to stack slot and count RAM are not excluded.',
        },
        'alias_matrix': aliases,
        'conditional_output0_to_count1': {
            'index': 133, 'target_byte': '0xc145d044',
            'loaded_word': f'0x{source:08x}',
            'local_requirements': [
                '0x2e3b4c(0) != 0x90000',
                '0x2e29cc(0) >= 134 at relevant loop checks',
                'lower byte of loaded word determines subsequent index-1 count',
            ],
        },
        'limits': [
            'Direct ARM branch candidates do not exclude indirect calls to the generic setter.',
            'The audited explicit initialization yields count0 <= 10; later aliases or indirect writes remain open.',
            'Actual runtime count/status/loaded-word values and producer order are unmeasured.',
            'The alias is conditional; no camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'alias': 'output0_to_count1_at_index133'}))


if __name__ == '__main__':
    main()
