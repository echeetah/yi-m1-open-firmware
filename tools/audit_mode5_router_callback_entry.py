#!/usr/bin/env python3
"""Read-only caller/registration evidence for the second b1c28 entry."""

import json
from pathlib import Path
import sys

from trusted_image import Image, BASES, sha


TARGETS = [0xb1930, 0xb1c28, 0x3fd764, 0x3fd778, 0x150a74, 0x150aa0]


def words(image, value):
    pattern = value.to_bytes(4, 'little')
    result = []
    for name, blob in image.blobs.items():
        offset = 0
        while True:
            offset = blob.find(pattern, offset)
            if offset < 0:
                break
            result.append({'section': name, 'vma': f'0x{BASES[name]+offset:08x}',
                           'aligned': offset % 4 == 0})
            offset += 1
    return result


def instruction(image, address, expected_mnemonic, expected_operands):
    row = image.disasm(address, address + 4)[0]
    assert (row['mnemonic'], row['operands']) == (expected_mnemonic, expected_operands)
    return row


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    queue_predecessor = Path(__file__).resolve().parents[1] / 'evidence/http-shoot-deferred-gui-v5.json'
    assert queue_predecessor.exists()
    branches = image.branch_candidates(TARGETS)
    callers = {f'0x{target:08x}': [image.disasm(int(row['vma'], 16), int(row['vma'], 16)+4)[0]
                                   for row in branches[f'0x{target:08x}']]
               for target in TARGETS}
    assert [x['vma'] for x in callers['0x000b1930']] == ['0x000b1c7c']
    assert [x['vma'] for x in callers['0x000b1c28']] == ['0x0001d260', '0x003fd7e8']
    assert [x['vma'] for x in callers['0x003fd764']] == ['0x00150a98', '0x00150b04']
    assert callers['0x003fd778'] == []
    assert len(callers['0x00150a74']) == 11
    assert [x['vma'] for x in callers['0x00150aa0']] == ['0x0014e4a0']
    pointers = {f'0x{target:08x}': words(image, target) for target in TARGETS}
    assert pointers['0x000b1930'] == [] and pointers['0x000b1c28'] == []
    assert pointers['0x003fd778'] == [
        {'section': 'text', 'vma': '0x003fd7f8', 'aligned': True}]
    anchors = [
        instruction(image, 0x3fd768, 'movs', 'r1, r0'),
        instruction(image, 0x3fd76c, 'ldrne', 'r0, [pc, #0x84]'),
        instruction(image, 0x3fd770, 'movne', 'r2, #8'),
        instruction(image, 0x3fd774, 'b', '#0x26e74'),
        instruction(image, 0x26e74, 'blne', '#0x26c94'),
        instruction(image, 0x26ca8, 'mov', 'r3, #0x15'),
        instruction(image, 0x26cb0, 'str', 'r0, [sp, #0x208]'),
        instruction(image, 0x26cbc, 'bl', '#0x18dbb0'),
        instruction(image, 0x26cc0, 'ldr', 'r1, [pc, #0xdc]'),
        instruction(image, 0x150a84, 'cmp', 'r0, #1'),
        instruction(image, 0x150a88, 'ldreq', 'r0, [pc, #0xac]'),
        instruction(image, 0x150a8c, 'moveq', 'r1, #0'),
        instruction(image, 0x150a90, 'stmeq', 'sp, {r0, r1}'),
        instruction(image, 0x150a94, 'moveq', 'r0, sp'),
        instruction(image, 0x150a98, 'bleq', '#0x3fd764'),
        instruction(image, 0x150af4, 'ldreq', 'r0, [pc, #0x40]'),
        instruction(image, 0x150af8, 'moveq', 'r1, #0'),
        instruction(image, 0x150afc, 'stmeq', 'sp, {r0, r1}'),
        instruction(image, 0x150b00, 'moveq', 'r0, sp'),
        instruction(image, 0x150b04, 'bleq', '#0x3fd764'),
        instruction(image, 0x26cd4, 'ldr', 'r2, [pc, #0xcc]'),
        instruction(image, 0x26ce0, 'mov', 'r2, #0x20c'),
        instruction(image, 0x26ce4, 'bl', '#0x126d88'),
        instruction(image, 0x26a90, 'ldr', 'r2, [pc, #0x310]'),
        instruction(image, 0x26a9c, 'bl', '#0x126e08'),
        instruction(image, 0x26aa8, 'ldr', 'r0, [sp]'),
        instruction(image, 0x26aac, 'sub', 'r1, r0, #0x15'),
        instruction(image, 0x26ab0, 'cmp', 'r1, #1'),
        instruction(image, 0x26ab8, 'ldr', 'r1, [sp, #0x208]'),
        instruction(image, 0x26ac0, 'addne', 'r0, sp, #4'),
        instruction(image, 0x26ac4, 'blxne', 'r1'),
        instruction(image, 0x3fd77c, 'movs', 'r4, r0'),
        instruction(image, 0x3fd788, 'bl', '#0x3fd820'),
        instruction(image, 0x3fd78c, 'ldreq', 'r0, [pc, #0x68]'),
        instruction(image, 0x3fd790, 'strbeq', 'r1, [r0, #0xc]'),
        instruction(image, 0x3fd798, 'cmp', 'r1, #1'),
        instruction(image, 0x3fd79c, 'ldreq', 'r2, [pc, #0x58]'),
        instruction(image, 0x3fd7a0, 'strbeq', 'r1, [r2, #0xc]'),
        instruction(image, 0x3fd7a4, 'ldreq', 'r2, [pc, #0x54]'),
        instruction(image, 0x3fd7a8, 'mvneq', 'r0, #0'),
        instruction(image, 0x3fd7ac, 'streq', 'r0, [r2, #0x1d0]'),
        instruction(image, 0x3fd7c4, 'mov', 'r0, #3'),
        instruction(image, 0x3fd7c8, 'strb', 'r0, [r2, #0xc]'),
        instruction(image, 0x3fd7dc, 'mov', 'r0, #1'),
        instruction(image, 0x3fd7e0, 'bl', '#0xb3f04'),
        instruction(image, 0x3fd7e4, 'ldr', 'r0, [pc, #0x18]'),
        instruction(image, 0x3fd7e8, 'bl', '#0xb1c28'),
        instruction(image, 0x3fd820, 'ldr', 'r1, [r4, #4]'),
        instruction(image, 0x3fd824, 'cmp', 'r1, #0'),
    ]
    by_pc = {int(row['vma'], 16): row for row in anchors}
    assert by_pc[0x3fd76c]['literal']['u32'] == '0x003fd778'
    assert by_pc[0x150a88]['literal']['u32'] == '0x00150a64'
    assert by_pc[0x150af4]['literal']['u32'] == '0x00150a64'
    assert by_pc[0x3fd79c]['literal']['u32'] == '0xc140116c'
    assert by_pc[0x3fd7a4]['literal']['u32'] == '0xc14038e4'
    assert by_pc[0x3fd7e4]['literal']['u32'] == '0x0000cb64'
    assert by_pc[0x26cc0]['literal']['u32'] == '0xc140e5e0'
    assert by_pc[0x26cd4]['literal']['u32'] == '0xc14e1258'
    assert by_pc[0x26a90]['literal']['u32'] == '0xc14e1258'
    assert by_pc[0x3fd78c]['literal']['u32'] == '0xc140116c'
    evidence = {
        'scope': 'saved trusted sections: aligned A32 direct branches plus exact 4-byte pointer values; selected callback enqueue and runtime-byte stores',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_queue_evidence_sha256': sha(queue_predecessor.read_bytes()),
        'direct_branches_to_targets': callers,
        'exact_pointer_words_all_alignments': pointers,
        'anchors': anchors,
        'registration_window_150a74': image.disasm(0x150a74, 0x150a9c),
        'registration_window_150aa0': image.disasm(0x150ae0, 0x150b08),
        'callback_wrapper_3fd764': image.disasm(0x3fd764, 0x3fd778),
        'callback_payload_26c94': image.disasm(0x26c94, 0x26cf4),
        'callback_consumer_26a6c': image.disasm(0x26a6c, 0x26ad0),
        'callback_body_3fd778': image.disasm(0x3fd778, 0x3fd7f0),
        'limits': [
            'For the two found direct wrappers, selector 0 reaches the callback only if the 8-byte copy/queue delivery succeeds without payload mutation; this is not live execution evidence.',
            'Other computed or runtime-built producers could submit selector 1 or 2.',
            'Direct branch and exact pointer scans do not exclude computed targets, runtime-added callbacks, Thumb or other stages.',
            'A fresh runtime write of 1 before b1c28 cannot by itself prove boot restoration from a persistent carrier.',
            'The caller guard, original shadow source and actual USB backend remain unverified.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'b1930_direct_callers': 1,
                      'b1c28_direct_callers': 2, 'callback_pointer': '0x003fd778'}))


if __name__ == '__main__':
    main()
