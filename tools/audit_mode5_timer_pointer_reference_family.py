#!/usr/bin/env python3
"""Bound direct timer-pointer references and output aliases in saved A32 text."""

import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


TARGETS = (0xc14de438, 0xc14de43c, 0xc14de46c, 0x5ffe0174)
REFS = {
    0x54c4: 0xc14de438,
    0x54f0: 0xc14de43c,
    0x55b4: 0xc14de438,
    0x56ac: 0xc14de438,
    0x5718: 0xc14de43c,
    0x5774: 0xc14de43c,
    0x57b4: 0xc14de43c,
}
ANCHORS = {
    0x2340: ('bl', '#0x54ec'),
    0x54f0: ('ldr', 'r4, [pc, #0x308]'),
    0x54f8: ('mov', 'r1, r4'),
    0x54fc: ('add', 'r5, r4, #0x30'),
    0x5500: ('mov', 'r0, r5'),
    0x5504: ('bl', '#0x5aac'),
    0x5aac: ('ldr', 'r3, [pc, #0x40]'),
    0x5abc: ('stm', 'r0, {r3, ip}'),
    0x5ac4: ('add', 'r3, r3, #0x80'),
    0x5ad8: ('stm', 'r1, {r3, ip}'),
    0x54c4: ('ldr', 'r5, [pc, #0x330]'),
    0x54c8: ('ldm', 'r5, {r1, r2}'),
    0x54dc: ('strne', 'r1, [r0, #4]'),
    0x55b4: ('ldr', 'r4, [pc, #0x240]'),
    0x5618: ('ldr', 'r3, [r4, #0x34]'),
    0x5690: ('ldr', 'r1, [r4, #0x34]'),
    0x56ac: ('ldr', 'r4, [pc, #0x148]'),
    0x56cc: ('ldr', 'r0, [r4, #0x34]'),
    0x5718: ('ldr', 'r5, [pc, #0xe0]'),
    0x5714: ('push', '{r4, r5, r6, lr}'),
    0x5764: ('strb', 'r0, [r4]'),
    0x576c: ('pop', '{r4, r5, r6, pc}'),
    0x5774: ('ldr', 'r4, [pc, #0x84]'),
    0x5794: ('ldr', 'r1, [r4]'),
    0x57a0: ('str', 'r2, [r1, #4]'),
    0x57b4: ('ldr', 'r5, [pc, #0x44]'),
    0x57b0: ('push', '{r4, r5, r6, lr}'),
    0x57e4: ('ldr', 'r2, [r5, #0x30]'),
    0x57f4: ('str', 'r5, [r4]'),
    0x57f8: ('b', '#0x5768'),
    0x191af0: ('bl', '#0x191e44'),
    0x191af4: ('mov', 'r0, #5'),
    0x191af8: ('bl', '#0x57b0'),
    0x191aec: ('push', '{r0, r1, r4, r5, lr}'),
    0x191e44: ('add', 'r1, sp, #4'),
    0x191e48: ('mov', 'r4, r0'),
    0x191b00: ('add', 'r1, sp, #3'),
    0x191b08: ('mov', 'r0, #5'),
    0x191b0c: ('bl', '#0x5714'),
    0x191b10: ('bl', '#0x191e38'),
    0x191e38: ('mov', 'r1, r4'),
    0x191b14: ('bl', '#0x57b0'),
    0x191b64: ('mov', 'r0, r4'),
    0x191b68: ('bl', '#0x191aec'),
    0x191c18: ('mov', 'r0, sp'),
    0x191c1c: ('bl', '#0x191aec'),
    0x191c38: ('mov', 'r0, sp'),
    0x191c3c: ('bl', '#0x191aec'),
    0x191c54: ('bl', '#0x322414'),
    0x191c58: ('bl', '#0x191aec'),
    0x322418: ('mov', 'r0, sp'),
    0x191c70: ('cmp', 'r0, #2'),
    0x191c74: ('ldrlo', 'r1, [pc, #0x188]'),
    0x191c78: ('addlo', 'r0, r1, r0, lsl #3'),
    0x191c7c: ('blo', '#0x191aec'),
    0x191c98: ('mov', 'r0, sp'),
    0x191c9c: ('bl', '#0x191aec'),
    0x191d30: ('lsl', 'r4, r4, #0x18'),
    0x191d34: ('ldr', 'r1, [pc, #0xcc]'),
    0x191d38: ('asr', 'r4, r4, #0x18'),
    0x191d3c: ('add', 'r0, r1, r4, lsl #3'),
    0x191d40: ('bl', '#0x191aec'),
    0x191d70: ('mov', 'r0, sp'),
    0x191d74: ('bl', '#0x191aec'),
    0x2884: ('mov', 'r1, sp'),
    0x2888: ('mov', 'r0, #2'),
    0x288c: ('bl', '#0x57b0'),
    0x28ac: ('add', 'r1, sp, #4'),
    0x28b0: ('mov', 'r0, #2'),
    0x28b4: ('bl', '#0x57b0'),
    0x57c8: ('mov', 'r4, r1'),
}


def exact_words(blob, value):
    needle = struct.pack('<I', value)
    return [i for i in range(0, len(blob)-3, 4) if blob[i:i+4] == needle]


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    words = {
        f'0x{value:08x}': {
            name: [f'0x{offset:08x}' for offset in exact_words(blob, value)]
            for name, blob in im.blobs.items()}
        for value in TARGETS
    }
    assert words['0xc14de438']['text'] == ['0x000037fc']
    assert words['0xc14de43c']['text'] == ['0x00003800']
    assert all(not words[f'0x{value:08x}'][name]
               for value in (0xc14de46c, 0x5ffe0174)
               for name in im.blobs)
    # A32 LDR-immediate can reach at most +/-0xfff from PC+8. Both exact
    # literal slots are at 57fc/5800; this window covers every aligned ref.
    refs = {}
    for row in im.disasm(0x47f0, 0x6800):
        literal = row.get('literal', {}).get('u32')
        if literal in ('0xc14de438', '0xc14de43c', '0xc14de46c'):
            refs[int(row['vma'], 16)] = int(literal, 16)
    assert refs == REFS, (refs, REFS)
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(a), row)
        anchors.append(row)
    assert int(im.disasm(0x5aac, 0x5ab0)[0]['literal']['u32'],16) == 0x22810000
    assert 0xc14de43c + 0x30 == 0xc14de46c
    assert 0xc14de438 + 0x34 == 0xc14de46c
    branches = im.branch_candidates([0x54ec, 0x5aac, 0x5714, 0x57b0, 0x191aec])
    assert [x['vma'] for x in branches['0x000054ec']] == ['0x00002340']
    assert [x['vma'] for x in branches['0x00005aac']] == ['0x00005504']
    assert [x['vma'] for x in branches['0x00005714']] == ['0x00191b0c']
    assert [x['vma'] for x in branches['0x000057b0']] == [
        '0x0000288c', '0x000028b4', '0x00191af8', '0x00191b14']
    assert [x['vma'] for x in branches['0x00191aec']] == [
        '0x00191b68', '0x00191c1c', '0x00191c3c', '0x00191c58',
        '0x00191c7c', '0x00191c9c', '0x00191d40', '0x00191d74']
    assert int(im.disasm(0x191c74,0x191c78)[0]['literal']['u32'],16)==0xc144eeec
    assert int(im.disasm(0x191d34,0x191d38)[0]['literal']['u32'],16)==0xc144efec
    assert not 0xc144eeec <= 0xc14de46c <= 0xc144eeec+8
    assert not 0xc144efec-128*8 <= 0xc14de46c <= 0xc144efec+127*8
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-precopy-late-one-alias-251-v3.json'
    evidence = {
        'scope': 'exact aligned words and PC-relative literal refs for two timer bases; direct A32 callers of output helpers; not a full alias/copy/interrupt census',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_251_sha256': sha(prior.read_bytes()),
        'exact_aligned_words': words,
        'all_literal_refs_in_possible_a32_window': [im.disasm(a, a+4)[0] for a in REFS],
        'anchors': anchors,
        'direct_callers': branches,
        'initial_slot_values': {'c14de46c': '0x22810000', 'c14de43c': '0x22810080'},
        'selected_57b0_output_origins': {
            '0x0000288c': 'caller sp', '0x000028b4': 'caller sp+4',
            '0x00191af8': 'caller sp+4',
            '0x00191b14': 'r4 saved from 191aec input r0; all eight direct A32 entry origins below',
        },
        'selected_5714_output_origin': {'0x00191b0c': 'caller sp+3'},
        'direct_191aec_input_origins': {
            '0x00191b68': 'recursive, preserves input pointer',
            '0x00191c1c': 'caller sp', '0x00191c3c': 'caller sp',
            '0x00191c58': 'caller sp via 322414',
            '0x00191c7c': 'c144eeec+8*index, index 0 or 1',
            '0x00191c9c': 'caller sp',
            '0x00191d40': 'c144efec+8*signed_byte, bounded -128..127',
            '0x00191d74': 'caller sp',
        },
        'next_cutset': 'indirect/range writes or non-A32 callers of timer APIs and other writes to c14de46c between 5abc and 191bd8',
        'limits': [
            'No exact word/literal does not rule out computed constants, pointers, copies, DMA, Thumb, BootROM or runtime mutation.',
            'Direct branch candidates are not a complete indirect call graph.',
            'The direct A32 origins of 191b14 are bounded; indirect callers, anomalous stack alias and concurrent writes remain open.',
            'No firmware or camera code was executed.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'literal_refs': len(REFS),
                      'direct_57b0_callers': 4, 'direct_output_origins_bounded': 4}))


if __name__ == '__main__':
    main()
