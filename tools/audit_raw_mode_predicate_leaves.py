#!/usr/bin/env python3
"""Bounded saved-code leaf audit for raw callback's 0x6b690 keys 0/1."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = [
    ('switch_cases_0_1', 0x6b6b8, 0x6b700),
    ('byte_predicate', 0x1b0d0, 0x1b0dc),
    ('word_predicate', 0x17cad8, 0x17caf4),
    ('byte_predicate_wrapper', 0x6b658, 0x6b668),
    ('byte_predicate_leaf', 0x33fc0, 0x33fcc),
    ('mode_predicate', 0xe7690, 0xe76c8),
    ('return_flag', 0x2ea7c, 0x2ea84),
]
EXPECTED_BRANCHES = [
    (0x6b6b8, 'bl', '#0x1b0d0'),
    (0x6b6c0, 'bl', '#0x1b0d0'),
    (0x6b6d4, 'bl', '#0x17cae4'),
    (0x6b6dc, 'bl', '#0x6b658'),
    (0x6b6f0, 'bl', '#0xe7690'),
    (0x17caec, 'bl', '#0x17cad8'),
    (0x6b660, 'bl', '#0x33fc0'),
    (0xe76c4, 'b', '#0x2ea7c'),
]
EXPECTED_READS = [
    (0x6b698, 'ldr', 'r2, [pc, #0xb58]', 0xc09b2cc0),
    (0x1b0d0, 'ldrb', 'r0, [r2]', None),
    (0x6b6d0, 'ldr', 'r2, [pc, #0xb18]', 0xc09b2dd8),
    (0x17cae8, 'ldr', 'r1, [r2]', None),
    (0x6b65c, 'ldr', 'r2, [pc, #0xb90]', 0xc150ef0c),
    (0x33fc0, 'ldrb', 'r1, [r2]', None),
    (0xe7690, 'ldr', 'r2, [pc, #0xaec]', 0xc09b56cc),
    (0xe76a4, 'ldr', 'r2, [pc, #0xadc]', 0xc1513038),
    (0xe76b8, 'ldr', 'r2, [pc, #0xacc]', 0xc1401074),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    branches = []
    for address, mnemonic, operands in EXPECTED_BRANCHES:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        branches.append(row)
    reads = []
    for address, mnemonic, operands, literal in EXPECTED_READS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal is not None:
            assert int(row['literal']['u32'], 16) == literal, row
        reads.append(row)
    windows = []
    for label, start, end in WINDOWS:
        rows = im.disasm(start, end)
        direct_stores = [r for r in rows if r['mnemonic'].startswith(('str', 'stm', 'swp'))
                         and '[sp' not in r['operands']]
        assert not direct_stores, (label, direct_stores)
        windows.append(dict(label=label, start=f'0x{start:08x}',
                            end_exclusive=f'0x{end:08x}', rows=rows,
                            direct_stores=direct_stores))
    assert im.read(0x6b6b0, 6).hex() == '010313181e21'
    data = dict(
        scope='Only the saved local 0x6b690 case 0/1 arms and their explicitly enumerated short callees/tail. Not the whole 0x6eccc graph or side effects in higher callers.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        case_table=im.span(0x6b6b0, 6),
        selected_arms={'0': '0x0006b6b8', '1': '0x0006b6c0'},
        branch_anchors=branches, read_anchors=reads, audited_windows=windows,
        limitations=[
            'No direct non-stack str/stm/swp appears in the audited windows; a stack save of lr, interrupts and mutable RAM are separate concerns.',
            'The selected cases return a predicate to their caller; a higher caller can use that return value to act later.',
            'Other keys, other 0x6eccc callees, indirect calls and unexamined helper bodies are outside this bounded result.',
            'This does not map a physical button to the raw halfword or to GUI_event[+8].',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw mode-switch keys 0/1: bounded leaf calls/read-only windows verified')


if __name__ == '__main__':
    main()
