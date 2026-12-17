#!/usr/bin/env python3
"""Bounded audit of the zero-result branch after callback 0x16ae4."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2f3a24, 'ldr', 'r1, [pc, #0x948]', 0xc159c6c8),
    (0x2f3a28, 'ldr', 'r0, [r1]'),
    (0x2f3a2c, 'bx', 'lr'),
    (0x2f3a3c, 'ldr', 'r1, [pc, #0x928]', 0xc159c688),
    (0x2f3a40, 'ldr', 'r0, [r1]'),
    (0x2f3a44, 'bx', 'lr'),
    (0x100a88, 'mov', 'r4, r0'),
    (0x100a8c, 'cmp', 'r4, #0'),
    (0x100a90, 'bne', '#0x100acc'),
    (0x100a94, 'ldr', 'r0, [r6, #0x28]'),
    (0x100a98, 'ldr', 'r1, [sp, #0x10]'),
    (0x100a9c, 'cmp', 'r0, r1'),
    (0x100aa0, 'bhi', '#0x100acc'),
    (0x100aa4, 'bl', '#0x2f3a24'),
    (0x100aac, 'beq', '#0x100acc'),
    (0x100ab0, 'bl', '#0x2f3a3c'),
    (0x100ab8, 'mvnlt', 'r4, #0'),
    (0x100abc, 'blt', '#0x100acc'),
    (0x100ac0, 'bl', '#0x2f3a3c'),
    (0x100ac4, 'cmp', 'r0, #2'),
    (0x100ac8, 'beq', '#0x100a50'),
    (0x100af4, 'b', '#0x2cc30'),
    (0x2cc30, 'mov', 'r0, r4'),
    (0x2cc34, 'add', 'sp, sp, r2'),
    (0x2cc38, 'pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    (0x16fd4, 'bl', '#0x100708'),
    (0x16fd8, 'ldr', 'r0, [sp, #0x44]'),
    (0x16fe0, 'str', 'r0, [r1]'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for item in ANCHORS:
        address, mnemonic, operands = item[:3]
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if len(item) == 4:
            assert int(row['literal']['u32'], 16) == item[3], row
        anchors.append(row)
    entry_callers = im.branch_candidates([0x100708])['0x00100708']
    assert [int(r['vma'], 16) for r in entry_callers] == [0x16fd4]
    read_windows = []
    for start, end in [(0x2f3a24, 0x2f3a30), (0x2f3a3c, 0x2f3a48)]:
        rows = im.disasm(start, end)
        assert not [r for r in rows if r['mnemonic'].startswith(('str', 'stm', 'swp', 'bl'))]
        read_windows.append(dict(start=f'0x{start:08x}', end_exclusive=f'0x{end:08x}', rows=rows))
    zero_window = im.disasm(0x100a94, 0x100acc)
    assert not [r for r in zero_window if r['mnemonic'].startswith(('str', 'stm', 'swp'))]
    data = dict(
        scope='Immediate zero-result branch of 0x100708 after conditional 0x16ae4 invocation; saved A32 only.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors, direct_0x100708_entry_callers=entry_callers,
        read_only_helpers=read_windows,
        zero_branch=zero_window,
        loop_and_exit=im.disasm(0x100a50, 0x100af8),
        direct_caller_continuation=im.disasm(0x16fd0, 0x16ffc),
        derived={
            'helper_reads': ['0xc159c6c8', '0xc159c688'],
            'zero_branch_outcomes': 'branch to cleanup at 0x100acc or, if the second independent read of c159c688 equals 2, loop to 0x100a50',
            'return_status': 'cleanup 0x2cc30 returns r4; sole direct entry caller 0x16fd4 reloads r0 from its own stack at 0x16fd8',
        },
        limitations=[
            'The two reads of c159c688 are separate and mutable; they cannot be treated as one snapshot.',
            'Cleanup callees at 0x100acc..0x100af0 and the earlier callback at 0x100a70 may have side effects.',
            'No inference about indirect or interior-entry callers of 0x100708, or about a live camera state.',
            'This does not establish a GUI_event or physical-button identity.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw flag callback zero-branch and direct return sink verified')


if __name__ == '__main__':
    main()
