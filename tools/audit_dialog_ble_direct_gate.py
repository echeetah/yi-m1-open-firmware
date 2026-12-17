#!/usr/bin/env python3
"""Read-only verification of the ...a0 direct-confirm branch and its state sources."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

ANCHORS = {
    0x150100: ('bl', '#0x14ebec'),
    0x150104: ('bl', '#0xe948'),
    0xe948: ('mov', 'r7, r0'),
    0x1501b8: ('bl', '#0x163d78'),
    0x1501c4: ('bl', '#0x1902f8'),
    0x1501d0: ('beq', '#0x150244'),
    0x150244: ('cmp', 'r7, #1'),
    0x150248: ('beq', '#0x150260'),
    0x15024c: ('bl', '#0x14b858'),
    0x150254: ('bne', '#0x150260'),
    0x150258: ('bl', '#0x150b84'),
    0x15025c: ('beq', '#0x150284'),
    0x150260: ('cmp', 'r6, #3'),
    0x15027c: ('bne', '#0x150818'),
    0x150280: ('b', '#0x15038c'),
    0x150b88: ('bl', '#0x14e770'),
    0x14e770: ('mov', 'r2, #8'),
    0x14e69c: ('ldr', 'r1, [pc, #0x654]'),
    0x14e6a0: ('ldr', 'r0, [r1, r2]'),
    0x14b858: ('ldr', 'r1, [pc, #0x914]'),
    0x14b85c: ('b', '#0xf10c'),
    0x14ebec: ('ldr', 'r1, [pc, #0x128]'),
    0x14ebf0: ('b', '#0xf10c'),
    0xf10c: ('ldr', 'r0, [r1]'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
    0x14fe7c: ('bne', '#0x150060'),
    0x14e210: ('bl', '#0x14e808'),
    0x14e820: ('str', 'r0, [r4, #8]'),
    0x14e21c: ('bl', '#0x150b84'),
    0x14e230: ('mov', 'r0, #1'),
    0x14e234: ('bl', '#0x14e7c4'),
    0x14e800: ('beq', '#0x14e778'),
    0x14e788: ('str', 'r0, [r1]'),
    0x1d374: ('ldr', 'r0, [pc, #0xb04]'),
    0x1d37c: ('bl', '#0x2547c'),
    0x1cfe8: ('ldr', 'r7, [pc, #0xdc]'),
    0x1cfec: ('ldrh', 'r6, [sl]'),
    0x1d14c: ('subs', 'r5, r6, r0'),
    0x1d150: ('bhs', '#0x1d1c8'),
    0x1d158: ('subs', 'r5, r5, r0'),
    0x1d15c: ('bhs', '#0x1d198'),
    0x1d164: ('subs', 'r5, r5, r0'),
    0x1d168: ('beq', '#0x1d45c'),
    0x1d16c: ('adds', 'r5, r5, #0xf8'),
    0x1d170: ('adds', 'r5, r5, #2'),
    0x1d174: ('bhs', '#0x1d350'),
    0x1d358: ('cmp', 'r6, r7'),
    0x1d35c: ('beq', '#0x1d36c'),
    0x1d368: ('bne', '#0x1d384'),
    0x1dc1c: ('bl', '#0x13d5dc'),
    0x13d5e0: ('mov', 'r4, r0'),
    0x1dd34: ('mov', 'r0, r4'),
    0x1dd38: ('bl', '#0x1d730'),
    0x1d734: ('mov', 'r7, r0'),
    0x1d75c: ('mov', 'r0, r7'),
    0x1d760: ('bl', '#0x1cfd8'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x14e69c, 0x14e6a0)[0]['literal']['u32'] == '0xc09c1c54'
    assert im.disasm(0x14b858, 0x14b85c)[0]['literal']['u32'] == '0xc1514a14'
    assert im.disasm(0x14ebec, 0x14ebf0)[0]['literal']['u32'] == '0xc1514a28'
    assert im.disasm(0x1d374, 0x1d378)[0]['literal']['u32'] == '0x00010071'
    for at, value in ((0x1cfe8, 0xc30e), (0x1d148, 0xcb23),
                      (0x1d154, 0xfffffedd), (0x1d160, 0xfffffa08)):
        assert im.disasm(at, at+4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert im.u32(0xc09c1c5c) == 1
    targets = (0xc1514a28, 0xc1514a14, 0xc09c1c54, 0x10071)
    occurrences = {}
    for target in targets:
        rows = []
        for name, blob in im.blobs.items():
            for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
                if word == target:
                    rows.append(im.span(BASES[name] + index*4, 4))
        occurrences[f'0x{target:08x}'] = rows
    assert [r['vma'] for r in occurrences['0xc1514a28']] == ['0x0014ed1c']
    assert [r['vma'] for r in occurrences['0xc1514a14']] == ['0x0014c174']
    assert [r['vma'] for r in occurrences['0x00010071']] == ['0x0001de80']
    branch_code = 0x10+0x49+9+0xffbe+0x40+1+0xf+1
    assert branch_code == 0x10071
    raw_candidates = []
    mask = 0xffffffff
    for raw in range(0x10000):
        if raw >= 0xcb23:  # 0x1d150 bhs
            continue
        word = (raw-0xcb23) & mask
        if word >= 0xfffffedd:  # 0x1d15c bhs
            continue
        word = (word-0xfffffedd-0xfffffa08) & mask
        if word == 0:  # 0x1d168 beq
            continue
        word = (word+0xf8) & mask
        if word+2 > mask:  # 0x1d174 bhs after the second ADD
            raw_candidates.append(raw)
    assert raw_candidates == [0xc30e, 0xc30f]
    result = dict(
        scope='Conditional ...a0 direct call vs dialog-entry truth table; no runtime reachability, payload semantics or successful pairing claim',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        saved_word=im.span(0xc09c1c5c, 4),
        exact_aligned_word_occurrences=occurrences,
        branch_code=f'0x{branch_code:08x}',
        raw_halfword_candidates_to_0x1d350=[f'0x{x:04x}' for x in raw_candidates],
        windows={
            'uuid_match_and_choice': im.disasm(0x15019c, 0x150284),
            'dialog_and_direct_exits': im.disasm(0x150300, 0x1503a0),
            'state_read_helpers': im.disasm(0x14e69c, 0x14e6a8)+im.disasm(0x14b858, 0x14b860)+im.disasm(0x14ebec, 0x14ebf4)+im.disasm(0x150b84, 0x150b94),
            'init_and_writer': im.disasm(0x14e208, 0x14e23c)+im.disasm(0x14e7c4, 0x14e808)+im.disasm(0x14e808, 0x14e82c),
            'event_10071_source': im.disasm(0x14df80, 0x14dfc8)+im.disasm(0x1dc18, 0x1dc48)+im.disasm(0x1dcf0, 0x1dd58)+im.disasm(0x1d730, 0x1d768)+im.disasm(0x1cfd8, 0x1cff0)+im.disasm(0x1d148, 0x1d178)+im.disasm(0x1d350, 0x1d390),
            'callee_entry': im.disasm(0x14fe54, 0x14fe80),
        },
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'checked {len(anchors)} opcodes, four literals and saved state word')


if __name__ == '__main__':
    main()
