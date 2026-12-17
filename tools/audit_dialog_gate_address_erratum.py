#!/usr/bin/env python3
"""Verify the two actual RAM words on the dialog GUI-confirmation path."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

BASE = 0xc15579d4
MODE = 0xc15579d8
LAYOUT = 0xc15579dc
SELECTION = 0xc09cd0a8

ANCHORS = {
    0x18611c: ('ldr', 'ip, [pc, #0x14c]'),
    0x186124: ('ldr', 'r2, [ip, #4]'),
    0x186128: ('cmp', 'r2, #1'),
    0x18612c: ('cmpne', 'r2, #3'),
    0x186130: ('bne', '#0x186188'),
    0x186134: ('bl', '#0x16993c'),
    0x186144: ('blne', '#0x186000'),
    0x185f74: ('ldr', 'r1, [pc, #0x33c]'),
    0x185f84: ('ldr', 'r4, [pc, #0x2f0]'),
    0x185fdc: ('bl', '#0x309e58'),
    0x185fe0: ('moveq', 'r0, #1'),
    0x185fe4: ('bleq', '#0x14fe54'),
    0x309e58: ('ldr', 'r0, [r4]'),
    0x309e5c: ('cmp', 'r0, #1'),
    0x1859c4: ('ldr', 'ip, [pc, #0x8b8]'),
    0x1859fc: ('bl', '#0x1863e8'),
    0x1863e8: ('ldr', 'r0, [ip]'),
    0x1863ec: ('cmp', 'r0, #1'),
    0x185a28: ('str', 'r0, [ip]'),
    0x185c3c: ('ldr', 'r6, [pc, #0x638]'),
    0x185ce0: ('mov', 'r0, #1'),
    0x185ce4: ('str', 'r0, [r6, #4]'),
    0x185d10: ('bl', '#0x1859bc'),
    0x186338: ('ldr', 'r0, [pc, #-0xc4]'),
    0x18633c: ('str', 'r6, [r0]'),
    0x150378: ('beq', '#0x150398'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x186300: ('mov', 'r6, r0'),
    0x186318: ('cmp', 'r0, #0x1d00'),
    0x186320: ('popeq', '{r4, r5, r6, pc}'),
    0x18632c: ('bl', '#0x149c98'),
    0x186334: ('bne', '#0x186350'),
    0x186344: ('mov', 'r1, #0x1d00'),
    0x186348: ('bl', '#0x1492fc'),
}

LITERALS = {
    0x18611c: BASE,
    0x185f74: SELECTION,
    0x185f84: MODE,
    0x1859c4: LAYOUT,
    0x185c3c: MODE,
    0x186338: MODE,
}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, want in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == want, row
        anchors.append(row)
    for addr, value in LITERALS.items():
        row = im.disasm(addr, addr+4)[0]
        assert row['literal']['u32'] == f'0x{value:08x}', row
    assert BASE+4 == MODE and MODE+4 == LAYOUT

    exact = {f'0x{v:08x}': [] for v in (BASE, MODE, LAYOUT)}
    for name, blob in im.blobs.items():
        for i, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
            key = f'0x{word:08x}'
            if key in exact:
                exact[key].append(im.span(BASES[name]+i*4, 4))
    assert {key: len(value) for key, value in exact.items()} == {
        f'0x{BASE:08x}': 1, f'0x{MODE:08x}': 1, f'0x{LAYOUT:08x}': 1}
    windows = {
        'callback_mode_read': [(0x186118, 0x18614c)],
        'final_mode_read': [(0x185f70, 0x185f90), (0x185fd0, 0x185fe8),
                            (0x309e58, 0x309e64)],
        'layout_word_only': [(0x1859bc, 0x185a30), (0x185ce0, 0x185cec),
                             (0x1863e8, 0x1863f4)],
        'mode_writer': [(0x150368, 0x1503a0), (0x1862fc, 0x186350)],
    }
    result = {
        'scope': 'Exact-address correction for the shown GUI callback and final call; exact aligned words are not a whole-program alias census.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'address_equations': {'callback_base_plus_4': f'0x{MODE:08x}',
                              'layout_initializer_base_plus_4': f'0x{LAYOUT:08x}'},
        'anchors': anchors,
        'literal_values': {f'0x{k:08x}': f'0x{v:08x}' for k, v in LITERALS.items()},
        'exact_aligned_address_words': exact,
        'windows': {name: [im.disasm(start, end) for start, end in ranges]
                    for name, ranges in windows.items()},
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} anchors, {len(LITERALS)} literal identities, 3 exact address words')


if __name__ == '__main__':
    main()
