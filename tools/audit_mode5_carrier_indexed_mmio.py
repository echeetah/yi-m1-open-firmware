#!/usr/bin/env python3
"""Bound the address of the 41dc94 +0x1cc store for saved table indices 0/1."""

import json
from pathlib import Path
import struct
import sys

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x41daec: ('push', '{r4, r5, r6, lr}'),
    0x41daf4: ('ldr', 'r0, [pc, #0xe68]'),
    0x41daf8: ('ldr', 'r5, [r0, r1, lsl #2]'),
    0x41dafc: ('ldr', 'r0, [pc, #0xe68]'),
    0x41db0c: ('str', 'r1, [r0, r5]!'),
    0x41dc90: ('ldr', 'r1, [r4, #0x1d4]'),
    0x41dc94: ('str', 'r1, [r0, #0x1cc]'),
    0x22e6d8: ('mov', 'r0, sp'),
    0x22e6dc: ('bl', '#0x41daec'),
    0x3d7970: ('bl', '#0x41daec'),
    0x3d5d40: ('ldrb', 'r1, [r4, #0x148]'),
    0x419324: ('mov', 'r1, r4'),
    0x419328: ('mov', 'r0, sp'),
    0x41932c: ('bl', '#0x41daec'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.u32(0x41daf4 + 8 + 0xe68) == 0x853ca0
    assert im.u32(0x41dafc + 8 + 0xe68) == 0x30211d20
    first_table_words = [im.u32(0x853ca0 + 4*i) for i in (0, 1)]
    assert first_table_words == [0, 0x30000]

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    r0_r5_writes = []
    for address in range(0x41daec, 0x41dc98, 4):
        ins = next(md.disasm(im.read(address, 4), address), None)
        assert ins is not None, hex(address)
        writes = set(ins.regs_access()[1])
        if capstone.arm.ARM_REG_R0 in writes or capstone.arm.ARM_REG_R5 in writes:
            r0_r5_writes.append(im.disasm(address, address+4)[0])
    assert [int(x['vma'], 16) for x in r0_r5_writes] == [
        0x41daf4, 0x41daf8, 0x41dafc, 0x41db0c]
    assert not [x for x in im.disasm(0x41daec, 0x41dc98)
                if x['mnemonic'] in ('bl', 'blx', 'b', 'bx', 'pop')]

    branches = im.branch_candidates([0x41daec])
    assert [x['vma'] for x in branches['0x0041daec']] == [
        '0x0022e6dc', '0x003d7970', '0x0041932c']
    candidate_addrs = [0x30211d20 + word + 0x1cc
                       for word in first_table_words]
    assert candidate_addrs == [0x30211eec, 0x30241eec]
    required_word = (0xc1403ab0 - 0x30211d20 - 0x1cc) & 0xffffffff
    assert required_word == 0x911f1bc4
    required_word_counts = {name: blob.count(struct.pack('<I', required_word))
                            for name, blob in im.blobs.items()}
    assert required_word_counts == {'text': 0, 'rodata': 0, 'data': 0}
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-stack-callers-240-v1.json'
    evidence = {
        'scope': '41daec entry through 41dc94 on indices 0/1 of saved table 853ca0; not a full index or runtime table census',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_240_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'r0_or_r5_writes_to_store': r0_r5_writes,
        'direct_branch_candidates': branches,
        'saved_table_first_two_words': [f'0x{w:08x}' for w in first_table_words],
        'candidate_destinations_for_index_0_1': [f'0x{a:08x}' for a in candidate_addrs],
        'table_word_required_for_carrier_alias': f'0x{required_word:08x}',
        'required_word_occurrences_in_saved_sections': required_word_counts,
        'limits': [
            'The three direct A32 callers do not all prove their index is 0/1. Their origins and bounds need further tracing.',
            'The saved table may be read out of bounds or changed in RAM; the exact-word absence is not a runtime exclusion.',
            'Computed/indirect calls and other writes are not covered.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'direct_callers': 3,
                      'known_index_destinations': evidence['candidate_destinations_for_index_0_1']}))


if __name__ == '__main__':
    main()
