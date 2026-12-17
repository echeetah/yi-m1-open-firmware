#!/usr/bin/env python3
"""Bound two further direct register-store indices without running firmware."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x270620, 'push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    (0x270638, 'and', 'r4, r0, #1'),
    (0x270da8, 'mov', 'r1, r4'),
    (0x270db8, 'bl', '#0x254050'),
    (0x2da120, 'push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    (0x2da124, 'sub', 'sp, sp, #0x500'),
    (0x2da148, 'ldr', 'r4, [r0, #0x54]'),
    (0x2da150, 'lsl', 'r4, r4, #0x1b'),
    (0x2da154, 'lsr', 'r4, r4, #0x1f'),
    (0x2da158, 'str', 'r4, [sp, #0x10]'),
    (0x2da1c8, 'stm', 'sp, {r0, r7}'),
    (0x2da1cc, 'add', 'r1, sp, #4'),
    (0x2da1d0, 'mov', 'r0, sp'),
    (0x2da1d4, 'bl', '#0x2b4698'),
    (0x2daa08, 'ldr', 'r0, [sp, #0x10]'),
    (0x2daa0c, 'bl', '#0x297318'),
    (0x2b4698, 'b', '#0x2b5454'),
    (0x2b546c, 'streq', 'r0, [r4]'),
    (0x2b5470, 'streq', 'r0, [r5]'),
    (0x2b55b0, 'mvn', 'r0, #9'),
    (0x297318, 'push', '{r4, lr}'),
    (0x297324, 'mov', 'r4, r0'),
    (0x2973a4, 'mov', 'r1, r4'),
    (0x2973ac, 'bl', '#0x25da1c'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)

    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-indexed-register-stores-231.json'
    last = Path(__file__).resolve().parents[1] / 'evidence/mode5-stack-index-provenance-232-v2.json'
    prior = json.loads(predecessor.read_text())
    p231 = {int(x, 16) for f in prior['functions'] for x in f['other_direct_callers']}
    assert {0x270db8, 0x2973ac, 0x2b62d8, 0x2b638c} <= p231
    remaining = sorted(p231 - {0x270db8, 0x2973ac, 0x2b62d8, 0x2b638c})
    assert len(remaining) == 10

    f270 = im.disasm(0x270620, 0x270dbc)
    r4defs270 = [x for x in f270 if x['operands'].startswith('r4,') and
                 x['mnemonic'] not in ('cmp', 'tst', 'str')]
    assert [x['vma'] for x in r4defs270] == ['0x00270638']

    callers297 = im.branch_candidates([0x297318])['0x00297318']
    assert [x['vma'] for x in callers297] == ['0x002daa0c']
    f297 = im.disasm(0x297318, 0x2973b0)
    r4defs297 = [x for x in f297 if x['operands'].startswith('r4,') and
                 x['mnemonic'] not in ('cmp', 'tst', 'str')]
    assert [x['vma'] for x in r4defs297] == ['0x00297324']
    f2da = im.disasm(0x2da120, 0x2daa10)
    direct_slot_stores = [x for x in f2da if x['mnemonic'].startswith(('str', 'stm')) and
                          ('[sp, #0x10]' in x['operands'] or x['operands'].startswith('sp,'))]
    assert [(x['vma'], x['operands']) for x in direct_slot_stores] == [
        ('0x002da158', 'r4, [sp, #0x10]'), ('0x002da1c8', 'sp, {r0, r7}')]
    # The STM at 2da1c8 writes only SP and SP+4. Its callee writes through
    # those two arguments, and the stub at 2b55b0 returns a constant.
    assert im.disasm(0x2b5454, 0x2b547c)[3]['operands'] == '#0x2b55b0'
    stack_addresses = [x for x in f2da if x['mnemonic'].startswith(('add', 'mov')) and
                       (', sp' in x['operands'] or x['operands'].endswith(', sp'))]
    evidence = {
        'scope': 'Two further direct A32 indices in 0x25da1c/0x254050 caller set',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_231_sha256': sha(predecessor.read_bytes()),
        'predecessor_232_v2_sha256': sha(last.read_bytes()),
        'anchors': anchors,
        'r4_definitions_270620_to_270db8': r4defs270,
        'direct_callers_297318': callers297,
        'r4_definitions_297318_to_2973ac': r4defs297,
        'direct_stores_to_sp_slot_or_sp_start_2da120_to_2daa0c': direct_slot_stores,
        'stack_derived_address_instructions_2da120_to_2daa0c': stack_addresses,
        'argument_bit_formula_2da150_to_2da154': '(word_at_arg_plus_0x54 >> 4) & 1',
        'bounded_new_callers': ['0x00270db8', '0x002973ac'],
        'remaining_direct_callers': [f'0x{x:08x}' for x in remaining],
        'bounded_direct_callers_total': 28,
        'limits': [
            'The bit extraction proves a 0/1 value at its direct stack store; full transitive alias-freedom is not established.',
            'Normal callee returns preserve r4 under AAPCS; asynchronous register or stack mutation is not modeled.',
            'Ten other direct A32 calls, indirect/Thumb entries and runtime table mutation remain.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'new_bounded_direct_callers': 2,
                      'remaining_direct_callers': len(remaining)}))


if __name__ == '__main__':
    main()
