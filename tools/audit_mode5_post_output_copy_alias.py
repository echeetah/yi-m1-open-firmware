#!/usr/bin/env python3
"""Audit the caller-side copy after 0x2dceb4 for alias with object index."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2de820, 'mov', 'r7, r0'),
    (0x2de828, 'ldr', 'r1, [pc, #0xe94]'),
    (0x2de82c, 'mov', 'r0, #0x27c'),
    (0x2de830, 'mla', 'r5, r7, r0, r1'),
    (0x2de838, 'add', 'r4, r5, #0x60'),
    (0x2de8b4, 'str', 'r7, [r5, #0x16c]'),
    (0x2dea20, 'mov', 'r0, r7'),
    (0x2dea24, 'bl', '#0x2dfdcc'),
    (0x2dea2c, 'beq', '#0x2deaac'),
    (0x2dea54, 'bne', '#0x2deaac'),
    (0x2dea58, 'mov', 'r0, r7'),
    (0x2dea5c, 'bl', '#0x2e4dd4'),
    (0x2dea64, 'mov', 'fp, r0'),
    (0x2dea68, 'mov', 'r2, fp'),
    (0x2dea7c, 'mov', 'r1, r6'),
    (0x2dea84, 'mov', 'r0, r7'),
    (0x2dea88, 'bl', '#0x2dceb4'),
    (0x2dea8c, 'str', 'r0, [r5, #0x5c]'),
    (0x2dea90, 'mov', 'r1, #0'),
    (0x2dea94, 'cmp', 'r1, r0'),
    (0x2dea98, 'ldrlt', 'r2, [fp, r1, lsl #2]'),
    (0x2dea9c, 'strlt', 'r2, [r4, r1, lsl #2]'),
    (0x2deaa0, 'addlt', 'r1, r1, #1'),
    (0x2deaa4, 'blt', '#0x2dea94'),
    (0x2deaa8, 'b', '#0x2dec50'),
    (0x2dead0, 'bl', '#0x2dfc2c'),
    (0x2dceb8, 'mov', 'r5, r0'),
    (0x2dcebc, 'ldr', 'r0, [r1, #0xf0]'),
    (0x2dcec0, 'mov', 'r6, r2'),
    (0x2dcec4, 'lsl', 'r0, r0, #0xe'),
    (0x2dcec8, 'lsrs', 'r0, r0, #0x1e'),
    (0x2dcecc, 'bne', '#0x2dcfd4'),
    (0x2dced4, 'bl', '#0x2e3b4c'),
    (0x2dced8, 'cmp', 'r0, #0x90000'),
    (0x2dcee0, 'bne', '#0x2dcf48'),
    (0x2dcf44, 'b', '#0x2dcfc4'),
    (0x2dcfc4, 'mov', 'r0, r5'),
    (0x2dcfc8, 'bl', '#0x2e29cc'),
    (0x2dcfcc, 'and', 'r4, r0, #0xff'),
    (0x2dcfd0, 'b', '#0x2dd074'),
    (0x2dcfd4, 'mov', 'r4, #0'),
    (0x2dd034, 'bl', '#0x2e29cc'),
    (0x2dd038, 'and', 'r4, r0, #0xff'),
    (0x2dd070, 'mov', 'r4, #8'),
    (0x2dd074, 'mov', 'r0, r4'),
    (0x2dd078, 'pop', '{r4, r5, r6, r7, pc}'),
    (0x2e29d8, 'ldrb', 'r0, [r0, #0x10]'),
    (0x2e29e0, 'moveq', 'r0, #2'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, mnemonic, operands in ANCHORS:
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    assert int(im.disasm(0x2de828, 0x2de82c)[0]['literal']['u32'], 16) == 0xc145d7d0
    local_r4_writers = [x for x in im.disasm(0x2de838, 0x2deaa8)
                        if x['operands'].startswith('r4,') and
                        x['mnemonic'] not in ('str', 'cmp', 'tst', 'stm')]
    assert [x['vma'] for x in local_r4_writers] == ['0x002de838']
    assert not [x for x in im.disasm(0x2de838, 0x2deaa8)
                if x['operands'].startswith('r5,') and
                x['mnemonic'] not in ('str', 'cmp', 'tst', 'stm')]
    field_offset = 0x16c
    destination_offset = 0x60
    delta = field_offset - destination_offset
    assert delta == 0x10c and delta % 4 == 0
    index = delta//4
    assert index == 67
    first_count = index + 1
    assert first_count == 68
    object_base, object_stride = 0xc145d7d0, 0x27c
    output_base, output_stride = 0xc145ce30, 0x79c
    cases = []
    for i in (0, 1):
        object_field = object_base + object_stride*i + field_offset
        copy_target = object_base + object_stride*i + destination_offset + index*4
        source = output_base + output_stride*i + index*4
        assert object_field == copy_target
        cases.append({'constructor_index': i, 'target_field': f'0x{object_field:08x}',
                      'source_word': f'0x{source:08x}', 'copy_index': index,
                      'first_return_count_touching_field': first_count})
    assert [(x['constructor_index'], x['target_field'], x['source_word']) for x in cases] == [
        (0, '0xc145d93c', '0xc145cf3c'),
        (1, '0xc145dbb8', '0xc145d6d8'),
    ]
    calls = im.branch_candidates([0x2dfc2c, 0x2dceb4, 0x2deaac, 0x2dec50])
    assert [x['vma'] for x in calls['0x002dfc2c'] if 0x2de818 <= int(x['vma'],16) < 0x2ded80] == [
        '0x002dead0']
    assert [x['vma'] for x in calls['0x002deaac']] == ['0x002dea2c', '0x002dea54']
    assert '0x002deaa8' in [x['vma'] for x in calls['0x002dec50']]
    prior = Path(__file__).resolve().parents[1]/'evidence/mode5-count-cross-index-237-v4.json'
    assert prior.exists()
    evidence = {
        'scope': '0x2de818 caller-side copy after 0x2dceb4; direct A32 path only',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_237_v4_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'local_r4_writers': local_r4_writers,
        'field_alias_cases': cases,
        'direct_branch_candidates': calls,
        'conditions': [
            '0x2dea88 path selected by 0x2dfdcc and input byte checks',
            '((word[input+0xf0] >> 16) & 3) == 0 enters the count-return path',
            '0x2e29cc(index) >= 68 at 0x2dcfc8; both status outcomes join there',
            'Caller copy executes index 67 when returned count >= 68',
        ],
        'limits': [
            'No runtime count >= 68 is established; explicit count0 initializer is bounded <= 10.',
            'The word copied into the field may equal the old index by coincidence; it is not inspected here.',
            'Subsequent stores, asynchronous writers and indirect aliases are not excluded.',
            '0x2dfc2c is on the alternative branch in this function, not after 0x2dea88.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'copy_index': index, 'minimum_return_count': first_count}))


if __name__ == '__main__':
    main()
