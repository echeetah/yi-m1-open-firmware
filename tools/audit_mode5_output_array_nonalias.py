#!/usr/bin/env python3
"""Map direct stores of 0x2dceb4 against both object index fields."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2dea58, 'mov', 'r0, r7'),
    (0x2dea5c, 'bl', '#0x2e4dd4'),
    (0x2dea64, 'mov', 'fp, r0'),
    (0x2dea68, 'mov', 'r2, fp'),
    (0x2dea84, 'mov', 'r0, r7'),
    (0x2dea88, 'bl', '#0x2dceb4'),
    (0x2e4dd4, 'ldr', 'r2, [pc, #-0x6b0]'),
    (0x2e4dd8, 'ldr', 'r1, [pc, #-0x6b0]'),
    (0x2e4ddc, 'mla', 'r0, r2, r0, r1'),
    (0x2e4de0, 'add', 'r1, r2, r0'),
    (0x2e4de4, 'sub', 'r0, r1, #0x204'),
    (0x2dceb8, 'mov', 'r5, r0'),
    (0x2dcec0, 'mov', 'r6, r2'),
    (0x2dced4, 'bl', '#0x2e3b4c'),
    (0x2dced8, 'cmp', 'r0, #0x90000'),
    (0x2dcee0, 'bne', '#0x2dcf48'),
    (0x2dcf48, 'bl', '#0x2e29cc'),
    (0x2dcf4c, 'cmp', 'r0, #5'),
    (0x2dcf50, 'movge', 'r4, #0'),
    (0x2dcf54, 'bge', '#0x2dcfac'),
    (0x2dcfa4, 'str', 'r0, [r6, r7, lsl #2]'),
    (0x2dcfa8, 'add', 'r4, r4, #0x10000'),
    (0x2dcfac, 'lsr', 'r7, r4, #0x10'),
    (0x2dcfb4, 'bl', '#0x2e29cc'),
    (0x2dcfb8, 'lsl', 'r0, r0, #0x10'),
    (0x2dcfbc, 'cmp', 'r7, r0, lsr #16'),
    (0x2dcfc0, 'blo', '#0x2dcf98'),
    (0x2dd058, 'str', 'r0, [r6, #0x14]!'),
    (0x2dd06c, 'stmib', 'r6, {r0, r2}'),
    (0x2dd078, 'pop', '{r4, r5, r6, r7, pc}'),
    (0x2e29cc, 'ldr', 'r2, [pc, #-0x210]'),
    (0x2e29d0, 'ldr', 'r1, [pc, #-0x210]'),
    (0x2e29d4, 'mla', 'r0, r2, r0, r1'),
    (0x2e29d8, 'ldrb', 'r0, [r0, #0x10]'),
    (0x2e29e0, 'moveq', 'r0, #2'),
    (0x2e29e4, 'bx', 'lr'),
    (0x2e3b4c, 'ldr', 'r1, [pc, #0xbd4]'),
    (0x2e3b50, 'add', 'r0, r0, r0, lsl #7'),
    (0x2e3b54, 'add', 'r0, r1, r0, lsl #2'),
    (0x2e3b58, 'ldr', 'r0, [r0, #0x90]'),
    (0x2e298c, 'ldr', 'r3, [pc, #0x6b0]'),
    (0x2e2990, 'ldr', 'r2, [pc, #0x6a8]'),
    (0x2e2994, 'mla', 'r0, r3, r0, r2'),
    (0x2e2998, 'add', 'r0, r0, r1, lsl #2'),
    (0x2e299c, 'ldr', 'r0, [r0, #0x19c]'),
]

READ_ONLY_LEAVES = [
    (0x2e3b4c, 0x2e3b60),
    (0x2e36d4, 0x2e36e8),
    (0x2e36bc, 0x2e36d4),
    (0x2e29cc, 0x2e29e8),
    (0x2e298c, 0x2e29a4),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-post-store-prefix-235-v3.json'
    assert prior.exists()
    anchors = []
    for a, mnemonic, operands in ANCHORS:
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    assert im.disasm(0x2e4dd4, 0x2e4dd8)[0]['literal']['u32'] == '0x0000079c'
    assert im.disasm(0x2e4dd8, 0x2e4ddc)[0]['literal']['u32'] == '0xc145c898'
    assert im.disasm(0x2e29cc, 0x2e29d0)[0]['literal']['u32'] == '0x0000079c'
    assert im.disasm(0x2e29d0, 0x2e29d4)[0]['literal']['u32'] == '0xc145c898'
    assert im.disasm(0x2e3b4c, 0x2e3b50)[0]['literal']['u32'] == '0xc145fc90'
    assert im.disasm(0x2e298c, 0x2e2990)[0]['literal']['u32'] == '0x0000058c'
    assert im.disasm(0x2e2990, 0x2e2994)[0]['literal']['u32'] == '0xc145dcc8'
    assert not [x for x in im.disasm(0x2dea64, 0x2dea88)
                if x['operands'].startswith('fp,') and x['mnemonic'] not in ('cmp', 'tst', 'str') and
                x['vma'] != '0x002dea64']
    assert [x['vma'] for x in im.disasm(0x2de820, 0x2dea88)
            if x['operands'].startswith('r7,') and x['mnemonic'] not in ('cmp', 'tst', 'str')] == [
                '0x002de820']

    body = im.disasm(0x2dceb4, 0x2dd07c)
    stores = [x for x in body if x['mnemonic'].startswith(('str', 'stm'))]
    assert len(stores) == 14
    assert all('[r6' in x['operands'] or x['operands'].startswith('r6,') for x in stores)
    assert [x['vma'] for x in stores if 'r7, lsl #2' in x['operands']] == ['0x002dcfa4']
    assert [x['vma'] for x in body if x['operands'].startswith('r6,') and
            x['mnemonic'] not in ('cmp', 'tst', 'str', 'stm', 'stmib')] == ['0x002dcec0']
    direct_calls = [x for x in body if x['mnemonic'] in ('bl', 'blx')]
    allowed = {0x2e3b4c, 0x2e36d4, 0x2e36bc, 0x2e29cc, 0x2e298c}
    assert {int(x['operands'][1:], 16) for x in direct_calls} == allowed
    leaves = []
    for a, end in READ_ONLY_LEAVES:
        rows = im.disasm(a, end)
        assert not any(x['mnemonic'].startswith(('str', 'stm')) or
                       x['mnemonic'] in ('bl', 'blx') for x in rows), hex(a)
        assert rows[-1]['mnemonic'] == 'bx' and rows[-1]['operands'] == 'lr'
        leaves.append({'entry': f'0x{a:08x}', 'end_exclusive': f'0x{end:08x}',
                       'instruction_count': len(rows)})
    # LDRB yields 0..255 and maps 0 to 2. The unsigned BLO loop checks the
    # just-read count before every indexed store, so r7 <= 254 at that store.
    max_index = 254
    max_written_offset_inclusive = max(0x1f, max_index*4+3)
    object_base = 0xc145d7d0
    object_stride = 0x27c
    field_offset = 0x16c
    output_base = 0xc145c898+0x79c-0x204
    output_stride = 0x79c
    cases = []
    for producer_index in (0, 1):
        output = output_base + output_stride*producer_index
        for target_index in (0, 1):
            field = object_base + object_stride*target_index + field_offset
            distance = field-output
            overlap = 0 <= distance <= max_written_offset_inclusive and distance % 4 == 0
            cases.append({'producer_index': producer_index, 'target_object_index': target_index,
                          'field_address': f'0x{field:08x}', 'output_base': f'0x{output:08x}',
                          'field_distance_from_output': f'0x{distance:x}',
                          'max_direct_written_address': f'0x{output+max_written_offset_inclusive:08x}',
                          'indexed_word_store_overlap_possible': overlap,
                          'loop_index_to_hit_field': distance//4 if overlap else None})
    assert [(x['producer_index'], x['target_object_index'], x['loop_index_to_hit_field'])
            for x in cases if x['indexed_word_store_overlap_possible']] == [(1, 0, 220)]
    assert 220 < 255
    cross_source = {
        'count_byte_address_for_producer_1': f'0x{0xc145c898+0x79c+0x10:08x}',
        'status_word_address_for_producer_1': f'0x{0xc145fc90+0x204+0x90:08x}',
        'word_loaded_for_loop_index_220': f'0x{0xc145dcc8+0x58c+0x19c+220*4:08x}',
        'necessary_local_conditions': 'status != 0x90000; count byte >= 221 at the relevant loop tests',
    }
    evidence = {
        'scope': '0x2dceb4 direct-store overlap matrix for producer index 0/1 and target object index 0/1',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_235_v3_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'callee_direct_stores': stores,
        'callee_direct_calls': direct_calls,
        'checked_read_only_callees': leaves,
        'max_loop_index_at_store': max_index,
        'max_direct_written_offset_inclusive': f'0x{max_written_offset_inclusive:x}',
        'address_cases': cases,
        'cross_index_overlap_witness': cross_source,
        'limits': [
            'The overlap is a static conditional possibility; count/status values and execution were not measured.',
            'Same-index direct stores are non-aliasing, but producer 1 can overwrite object 0 at loop index 220.',
            'Asynchronous writes, further aliases and later calls including 0x2dfc2c are not excluded.',
            'This does not establish persistent preference source or boot-to-backend-5 execution.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'max_direct_written_offset':
                      f'0x{max_written_offset_inclusive:x}', 'cross_index_overlap': 'producer1_to_object0_at_220'}))


if __name__ == '__main__':
    main()
