#!/usr/bin/env python3
"""Bounded audit of aligned A32 immediate STR/STRB offset +0x7ac candidates."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = [
    (0x291fc8, 'str', 'r5, [sp, #0x7ac]'),
    (0x3d35ec, 'ldr', 'r0, [pc, #0x9e4]'),
    (0x3d35f0, 'ldr', 'r1, [r0]'),
    (0x3d35f8, 'and', 'r3, r0, #7'),
    (0x3d3608, 'mov', 'pc, lr'),
    (0x3d46ac, 'bl', '#0x3d35ec'),
    (0x3d476c, 'ldr', 'r2, [pc, #0x634]'),
    (0x3d4818, 'str', 'r2, [r1, #0x7ac]'),
    (0x3b86d0, 'ldr', 'r1, [pc, #0x1dc]'),
    (0x3b86d4, 'str', 'r0, [r1]'),
    (0x3544d0, 'bl', '#0x3b86d0'),
    (0xf6684, 'ldr', 'r0, [pc, #0xa4]'),
    (0xf6688, 'bl', '#0x3544cc'),
    (0x3fb160, 'ldr', 'r5, [pc, #0xd4]'),
    (0x3fb164, 'ldr', 'r0, [r5]'),
    (0x3fb170, 'ldr', 'r1, [pc, #0xc0]'),
    (0x3fb174, 'str', 'r1, [r0, #0x7ac]'),
    (0x419f10, 'ldr', 'r1, [pc, #0x638]'),
    (0x419fb0, 'str', 'r0, [r1, #0x7ac]'),
]

READ_ONLY_R1 = [(0x3d4880, 0x3d4898), (0x3d5d10, 0x3d5d24),
                (0x3d5cd8, 0x3d5ce8), (0x3d5cc0, 0x3d5cd8),
                (0x3d5cf8, 0x3d5d10), (0x3d5ec8, 0x3d5edc),
                (0x3d5d7c, 0x3d5d8c)]


def writes_register(row, register):
    return (row['operands'].startswith(register+',') and
            row['mnemonic'] not in ('str', 'strb', 'strh', 'stm', 'cmp', 'tst'))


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
    text_blob = im.blobs['text']
    candidates = []
    for n, (word,) in enumerate(struct.iter_unpack('<I', text_blob[:len(text_blob)//4*4])):
        # ARM single data transfer, immediate offset, store, offset exactly 0x7ac.
        if (word >> 26) & 3 != 1 or (word >> 25) & 1 or (word >> 20) & 1:
            continue
        if word & 0xfff != 0x7ac:
            continue
        address = BASES['text']+n*4
        row = im.disasm(address, address+4)[0]
        candidates.append(row)
    assert [(x['vma'], x['mnemonic']) for x in candidates] == [
        ('0x00291fc8', 'str'), ('0x003d4818', 'str'),
        ('0x003fb174', 'str'), ('0x00419fb0', 'str')]
    for address, value in ((0x3d35ec, 0xc1403d9c),
                           (0x3b86d0, 0xc1403d9c),
                           (0xf6684, 0xc1400444),
                           (0x3fb160, 0xc146f5dc),
                           (0x3fb170, 0x18518518),
                           (0x419f10, 0x300f0000)):
        assert int(im.disasm(address, address+4)[0]['literal']['u32'], 16) == value
    # The last direct load of r1 in the image-processing block is a fresh
    # global-pointer read; every intervening direct callee preserves r1.
    body = im.disasm(0x3d46ac, 0x3d4818)
    calls = [x for x in body if x['mnemonic'] in ('bl', 'blx')]
    assert [int(x['operands'][1:], 16) for x in calls] == [
        0x3d35ec, 0x3d4880, 0x3d5d10, 0x3d5d10, 0x3d5d10,
        0x3d5cc0, 0x3d5cc0, 0x3d5cc0,
        0x3d5cf8, 0x3d5cf8, 0x3d5cf8,
        0x3d5ec8, 0x3d5ec8, 0x3d5ec8]
    assert not [x for x in im.disasm(0x3d46b0, 0x3d4818)
                if writes_register(x, 'r1')]
    checked_callees = []
    nested_expected = {0x3d5d10: [0x3d5cd8], 0x3d5ec8: [0x3d5d7c]}
    for a, end in READ_ONLY_R1:
        rows = im.disasm(a, end)
        assert not [x for x in rows if writes_register(x, 'r1')]
        nested = [int(x['operands'][1:], 16) for x in rows
                  if x['mnemonic'] in ('bl', 'blx')]
        assert nested == nested_expected.get(a, []), hex(a)
        checked_callees.append({'entry': f'0x{a:08x}', 'end_exclusive': f'0x{end:08x}',
                                'instruction_count': len(rows),
                                'nested_calls': [f'0x{x:08x}' for x in nested]})
    # 0x3d5d10 -> 0x3d5cd8 and 0x3d5ec8 -> 0x3d5d7c are the only
    # nested calls in those audited helper bodies.
    assert not [x for x in im.disasm(0x419f14, 0x419fb0)
                if writes_register(x, 'r1') or x['mnemonic'] in ('bl', 'blx')]
    branches = im.branch_candidates([0x3b86d0, 0x3544cc])
    assert [x['vma'] for x in branches['0x003b86d0']] == ['0x003544d0']
    assert [x['vma'] for x in branches['0x003544cc']] == ['0x000f6688']
    absent_exact = {}
    for target in (0xc145d044, 0x2e29a4, 0x2e29b0):
        word = struct.pack('<I', target)
        absent_exact[f'0x{target:08x}'] = {name: blob.find(word) < 0
                                          for name, blob in im.blobs.items()}
        assert all(absent_exact[f'0x{target:08x}'].values())
    prior = Path(__file__).resolve().parents[1]/'evidence/mode5-post-output-copy-alias-238-v2.json'
    assert prior.exists()
    evidence = {
        'scope': 'All aligned A32 immediate STR/STRB encodings with offset 0x7ac in trusted .text; not all writers',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_238_v2_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'immediate_offset_candidates': candidates,
        'image_path_calls_after_global_load': calls,
        'checked_r1_preserving_helpers': checked_callees,
        'direct_branch_candidates': branches,
        'absent_exact_little_endian_words': absent_exact,
        'bounded_results': {
            '0x291fc8': 'stack-relative store',
            '0x3d4818': 'r1 freshly read from [c1403d9c] at 0x3d46ac; explicit direct initializer stores c1400444, yielding c1400bf0 if unchanged',
            '0x3fb174': 'base from [c146f5dc]; stored constant 0x18518518 has low byte 0x18 even if base aliases',
            '0x419fb0': 'r1 fixed at 0x300f0000, store address 0x300f07ac',
        },
        'limits': [
            'The scan covers one A32 immediate store encoding and exact offset only; computed offsets, STRH/STM, pointer-based copies and other aliases remain.',
            'The global [c1403d9c] could be changed by indirect or asynchronous writes; only its known direct initialization is traced.',
            'An absent exact pointer literal does not exclude computed or indirect calls.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'candidate_count': len(candidates)}))


if __name__ == '__main__':
    main()
