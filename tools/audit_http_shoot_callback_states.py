#!/usr/bin/env python3
"""Bounded state-switch and gate-writer audit for deferred RCDoShooting callback."""
import json
from pathlib import Path
import sys

from trusted_image import Image, BASES, sha


ANCHORS = [
    (0x1633dc, 'bl', '#0x14dec8'),
    (0x1633e4, 'cmp', 'r0, #4'),
    (0x1633e8, 'bhi', '#0x163514'),
    (0x1633ec, 'add', 'r1, pc, #4'),
    (0x1633f0, 'ldrb', 'r1, [r1, r0]'),
    (0x1633f4, 'add', 'pc, pc, r1, lsl #2'),
    (0x163400, 'bl', '#0x163560'),
    (0x16344c, 'bl', '#0x162514'),
    (0x163454, 'bl', '#0x163560'),
    (0x1634a0, 'bl', '#0x162514'),
    (0x1634bc, 'bl', '#0x163064'),
    (0x1634c4, 'ldr', 'r1, [pc, #0x64]'),
    (0x1634cc, 'strb', 'r0, [r1, #6]'),
    (0x1634d4, 'ldr', 'r4, [pc, #0x54]'),
    (0x1634dc, 'strb', 'r0, [r4, #4]'),
    (0x1634e8, 'streq', 'r6, [r4]'),
    (0x1634f0, 'ldr', 'r4, [pc, #0x38]'),
    (0x1634f8, 'strb', 'r0, [r4, #5]'),
    (0x1634fc, 'bl', '#0x14e570'),
    (0x163508, 'streq', 'r6, [r4]'),
    (0x163510, 'bleq', '#0x154394'),
    (0x163514, 'bl', '#0x16359c'),
    (0x163528, 'blne', '#0x14deec'),
    (0x1635a0, 'bl', '#0x163128'),
    (0x1635a4, 'ldr', 'r0, [r0, #4]'),
    (0x1635a8, 'cmp', 'r0, #2'),
    (0x1330b8, 'push', '{r1, r4, r5, r6, r7, sl, fp, lr}'),
    (0x133104, 'ldrsb', 'r0, [sl, #0x2b]'),
    (0x13310c, 'bne', '#0x13331c'),
    (0x133114, 'bl', '#0x163130'),
]


def aligned_words(im, value):
    b = value.to_bytes(4, 'little')
    found = {}
    for name, blob in im.blobs.items():
        positions = []
        pos = 0
        while True:
            pos = blob.find(b, pos)
            if pos < 0:
                break
            if pos % 4 == 0:
                positions.append(f'0x{BASES[name]+pos:08x}')
            pos += 1
        found[name] = positions
    return found


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        rows.append(row)
    table_bytes = list(im.read(0x1633f8, 5))
    cases = {str(i): f'0x{0x1633fc+4*offset:08x}'
             for i, offset in enumerate(table_bytes)}
    assert cases == {
        '0': '0x00163400', '1': '0x00163454', '2': '0x001634d4',
        '3': '0x001634f0', '4': '0x001634c4'}
    aux = im.branch_candidates([0x163130, 0x1330b8])
    assert [int(row['vma'], 16) for row in aux['0x00163130']] == [0x133114, 0x1633b8]
    assert aux['0x001330b8'] == []
    pointer_words = aligned_words(im, 0x1330b8)
    assert pointer_words == {'text': [], 'rodata': [], 'data': ['0xc09b84c8']}
    assert im.u32(0xc09b84c8) == 0x1330b8
    callback_interval_branches = {
        f'0x{target:08x}': [row for row in aux[f'0x{target:08x}']
                           if 0x1633d4 <= int(row['vma'], 16) < 0x163530]
        for target in [0x163130, 0x1330b8]}
    assert all(not hits for hits in callback_interval_branches.values())
    result = dict(
        scope='Five-way local state switch in 0x1633d4, exact direct setter callers, and aligned pointer occurrence for separate zero-writer callback. No full callee/alias census or live event ordering.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=rows,
        jump_table=im.span(0x1633f8, 5),
        jump_table_bytes=table_bytes,
        case_targets=cases,
        direct_branch_census=aux,
        no_direct_setter_branches_in_callback_interval=callback_interval_branches,
        zero_writer_function_pointer_words=pointer_words,
        zero_writer_function_pointer=im.span(0xc09b84c8, 4),
        limitations=[
            'Direct B/BL target census does not cover indirect calls or alias stores.',
            'The saved .data pointer at c09b84c8 is a dispatch candidate, not runtime evidence of its invocation.',
            'The callback state arms can call helpers with unknown transitive effects before the final gate; local absence of 0x163130 is not a no-write theorem.',
            'The five-way mapping is for preserved bytes; live first word of callback payload and queue acceptance remain unmeasured.',
        ],
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('five callback states, direct setter callers and saved zero-writer pointer verified')


if __name__ == '__main__':
    main()
