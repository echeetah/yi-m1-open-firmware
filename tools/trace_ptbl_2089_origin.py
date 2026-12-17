#!/usr/bin/env python3
"""Bounded static xrefs and callsite proof for PTBL command 0x2089.

Reads decoded section bytes only; never executes target instructions.
"""
import argparse
import json
import struct
from pathlib import Path

from trusted_image import BASES, Image, sha


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    im = Image()
    targets = [0x3122b4, 0x311aac, 0x110490, 0x23346c,
               0x2352d4, 0x235bc0, 0x31376c, 0x327204]
    branches = im.branch_candidates(targets)
    windows = [(0x0000dc00, 0x0000dc1c),
               (0x0002a7b8, 0x0002a7d0),
               (0x0010f4bc, 0x0010f4cc),
               (0x0010f780, 0x0010f7ac),
               (0x0010f8a0, 0x0010f8c0),
               (0x00110490, 0x001104a4),
               (0x0023346c, 0x002334b0),
               (0x002352d4, 0x00235310),
               (0x00235bc0, 0x00235c0c),
               (0x003117ac, 0x003117c0),
               (0x00311aac, 0x00311ae4),
               (0x00311b78, 0x00311ba8),
               (0x003122b4, 0x00312358),
               (0x00312478, 0x00312484),
               (0x0031376c, 0x003137a0),
               (0x00327204, 0x00327210),
               (0x003b4784, 0x003b4790)]
    rows = [dict(start=f'0x{s:08x}', end=f'0x{e:08x}', rows=im.disasm(s, e))
            for s, e in windows]
    pointer_hits = {}
    for value in (0x3122b4, 0x23346c, 0x2352d4, 0x235bc0, 0x2089):
        hits = []
        for name, blob in im.blobs.items():
            at = 0
            packed = struct.pack('<I', value)
            while (at := blob.find(packed, at)) != -1:
                hits.append(dict(section=name, vma=f'0x{BASES[name]+at:08x}',
                                 aligned=at % 4 == 0))
                at += 1
        pointer_hits[f'0x{value:08x}'] = hits
    # These positive controls catch a broken address mapping or branch decoder.
    assert [x['vma'] for x in branches['0x00235bc0']] == ['0x002352f4']
    assert [x['vma'] for x in branches['0x0023346c']] == ['0x00313798']
    assert [x['vma'] for x in branches['0x00311aac']] == ['0x0002a7cc']
    assert [x['vma'] for x in branches['0x00110490']] == [
        '0x0010f4c8', '0x0010f78c', '0x0010f7a8']
    expected = {0xdc18, 0x10f8bc, 0x110498, 0x3117bc,
                0x311ad0, 0x311ad8, 0x311ae0, 0x312318}
    actual = {int(x['vma'], 16) for x in branches['0x003122b4']}
    assert actual == expected, (actual, expected)
    assert pointer_hits['0x00002089'] == []
    anchors = {
        0x0000dc08: ('mov', 'r0, #0x32', None),
        0x0000dc10: ('add', 'r1, r0, #0x170', None),
        0x0002a7c4: ('ldr', 'r1, [pc, #0x3d0]', '0x00000102'),
        0x0010f4c4: ('ldr', 'r1, [pc, #0x6e8]', '0x00002001'),
        0x0010f788: ('ldr', 'r1, [pc, #0x42c]', '0x00002083'),
        0x0010f7a4: ('ldr', 'r1, [pc, #0x414]', '0x00002082'),
        0x0010f8b4: ('ldr', 'r1, [pc, #0x300]', '0x00002083'),
        0x00110494: ('mov', 'r0, #0x63', None),
        0x00233484: ('cmp', 'r5, #0x63', None),
        0x0023348c: ('tst', 'r6, #0x2000', None),
        0x0023349c: ('bl', '#0x2352d4', None),
        0x002352f4: ('bl', '#0x235bc0', None),
        0x00235bfc: ('beq', '#0x235c60', None),
        0x003117b4: ('ldr', 'r1, [pc, #0x368]', '0x00000101'),
        0x00311b78: ('subs', 'r1, r0, #1', None),
        0x00311b9c: ('subs', 'r1, r1, #0xd', None),
        0x00312310: ('ldr', 'r1, [pc, #0x120]', '0x00002001'),
        0x003122bc: ('cmp', 'r1, #0x2000', None),
        0x00312340: ('bl', '#0x31376c', None),
        0x00312478: ('mov', 'r5, r2', None),
        0x0031247c: ('mov', 'r4, r1', None),
        0x00313794: ('bl', '#0x327204', None),
        0x00313798: ('bl', '#0x23346c', None),
        0x00327204: ('mov', 'r2, r5', None),
        0x00327208: ('mov', 'r1, r4', None),
        0x003b4784: ('mov', 'r1, #0', None),
        0x003b478c: ('mov', 'pc, lr', None),
    }
    audited = []
    for pc, (mnemonic, operands, literal) in anchors.items():
        row, = im.disasm(pc, pc + 4)
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal is not None:
            assert row['literal']['u32'] == literal, row
        audited.append(row)
    result = dict(scope='canonical text/rodata/data; direct ARM branches and exact LE words only',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  branch_candidates=branches, exact_word_hits=pointer_hits,
                  exact_instruction_audit=audited, windows=rows)
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(status='pass', direct_3122b4_callers=len(actual),
                          origin_311aac_callers=len(branches['0x00311aac']),
                          exact_2089_words=len(pointer_hits['0x00002089']),
                          audited_instructions=len(audited))))


if __name__ == '__main__':
    main()
