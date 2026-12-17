#!/usr/bin/env python3
"""Bounded static census: A32 mov r0,#0x62 versus the outer GUI event code."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x14defc: ('add', 'r1, sp, #0x34'),
    0x14df00: ('stm', 'r1, {r0, r2, r4, ip}'),
    0x14df34: ('ldr', 'r1, [pc, #0x580]'),
    0x14df44: ('stm', 'sp, {r1, r2, r4, ip}'),
    0x14df4c: ('bl', '#0x26330'),
    0x25564: ('add', 'r0, sp, #0x14'),
    0x25568: ('mov', 'r1, #0x26'),
    0x2556c: ('bl', '#0x18df70'),
    0x255e0: ('add', 'r7, sp, #0x14'),
    0x255fc: ('add', 'r0, sp, #0x18'),
    0x25600: ('mov', 'r2, #0x90'),
    0x25604: ('bl', '#0x18dbb0'),
    0x25624: ('mov', 'r1, r7'),
    0x2562c: ('bl', '#0x126d88'),
    0x252e0: ('ldr', 'r0, [sp, #0x10]'),
    0x25304: ('str', 'r0, [sp, #8]'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x14de2c: ('ldr', 'r0, [r5]'),
    0x14de30: ('str', 'r0, [sp, #0x28]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert image.disasm(0x14df34, 0x14df38)[0]['literal']['u32'] == '0x00002329'
    direct = {int(r['vma'], 16) for r in image.branch_candidates([0x14deec])['0x0014deec']}
    assert len(direct) == 110
    text = image.blobs['text']
    pairs, other = [], []
    all_mov_r0 = []
    for n, (word,) in enumerate(struct.iter_unpack('<I', text[:len(text)//4*4])):
        if (word & 0x0fe00fff) != 0x03a00062:
            continue
        address = BASES['text'] + n * 4
        first = image.disasm(address, address + 4)[0]
        if first['operands'] != 'r0, #0x62':
            continue
        all_mov_r0.append(address)
        following = image.disasm(address + 4, address + 8)[0]
        item = {'mov': first, 'following': following}
        if address + 4 in direct and following['operands'] == '#0x14deec':
            next_word = image.u32(address + 4)
            assert (word >> 28) == (next_word >> 28), hex(address)
            pairs.append(item)
        else:
            other.append(item)
    assert len(all_mov_r0) == 44 and len(pairs) == 27 and len(other) == 17
    result = {
        'scope': 'A32 immediate MOV r0,#0x62 scan in canonical text; 27 direct adjacent calls to 0x14deec',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'text_aligned_words_scanned': len(text) // 4,
        'direct_branch_candidates_to_14deec': len(direct),
        'mov_r0_0x62_count': len(all_mov_r0),
        'adjacent_14deec_pairs': pairs,
        'other_mov_r0_0x62': other,
        'queue_and_gui_anchors': anchors,
        'limitations': [
            'An adjacent branch encoding can occur in non-code data; this is a candidate census, not a runtime call count.',
            'The outer-code-zero inference applies to the documented 0x25558 ring consumer with an unchanged buffer.',
            'Other consumers, alias writes, indirect callsites, other immediate encodings, and the true event-0x62 producer remain open.'
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(all_mov_r0)} MOV r0,#0x62 candidates; {len(pairs)} direct adjacent 0x14deec pairs; {len(anchors)} queue anchors')


if __name__ == '__main__':
    main()
