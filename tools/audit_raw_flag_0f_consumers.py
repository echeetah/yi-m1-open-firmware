#!/usr/bin/env python3
"""Bounded saved-code audit of mode-0x20 return 0x0f at fixed-slot callers."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1e8a0, 'mov', 'r1, #0x20'),
    (0x1e8a4, 'bl', '#0x1ee58'),
    (0x1e8a8, 'moveq', 'r0, #0xf'),
    (0x1e8ac, 'beq', '#0x1eaf0'),
    (0x16af0, 'bl', '#0x1e7c8'),
    (0x16af4, 'cmp', 'r0, #0xe'),
    (0x16af8, 'moveq', 'r0, #1'),
    (0x16afc, 'b', '#0x140ac'),
    (0x140ac, 'movne', 'r0, #0'),
    (0x140b0, 'pop', '{pc}'),
    (0x16f54, 'ldreq', 'r0, [pc, #0x870]'),
    (0x16f5c, 'streq', 'r0, [sp, #0x5c]'),
    (0x16fa0, 'add', 'r0, sp, #0x10'),
    (0x16fa4, 'bl', '#0x100660'),
    (0x507a0, 'bl', '#0x1e7c8'),
    (0x507a4, 'str', 'r0, [sp, #0x60]'),
    (0x507a8, 'bl', '#0x11ba14'),
    (0x507ac, 'bls', '#0x512d4'),
    (0x50c34, 'bl', '#0x1e7c8'),
    (0x50c38, 'str', 'r0, [sp, #0x60]'),
    (0x50c3c, 'bl', '#0x11ba14'),
    (0x50c40, 'bls', '#0x512d4'),
    (0x50cb4, 'bl', '#0x1e7c8'),
    (0x50cb8, 'str', 'r0, [sp, #0x60]'),
    (0x50cbc, 'bl', '#0x11ba14'),
    (0x50cc0, 'bls', '#0x512d4'),
    (0x510bc, 'bl', '#0x1e7c8'),
    (0x510c0, 'str', 'r0, [sp, #0x60]'),
    (0x510c4, 'bl', '#0x11ba14'),
    (0x510c8, 'bls', '#0x512d4'),
    (0x11ba14, 'subs', 'r0, r0, #0xe'),
    (0x11ba18, 'cmp', 'r0, #1'),
    (0x11ba1c, 'mov', 'pc, lr'),
    (0x512d4, 'ldr', 'r0, [sp, #0x60]'),
    (0x512dc, 'pop', '{r2, r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    (0x677f0, 'bl', '#0x50734'),
    (0x677f4, 'bl', '#0x19a88'),
    (0x19a8c, 'mov', 'r0, #0xff'),
    (0x679fc, 'bl', '#0x50734'),
    (0x67a00, 'bl', '#0xe18e8'),
    (0xe18ec, 'mov', 'r0, #0'),
    (0x6eb3c, 'bl', '#0x50734'),
    (0x6eb40, 'b', '#0x57a8'),
    (0x57a8, 'mov', 'r0, #0'),
    (0xcb7ac, 'bl', '#0x50734'),
    (0xcb7b0, 'mov', 'r0, #0'),
]
KNOWN_GUI_TARGETS = [0x32364c, 0x3224d0, 0x253b4, 0x14e3ac,
                     0x1499bc, 0x186118, 0x149c20]
EXPECTED_ENTRY_CALLERS = [0x677f0, 0x679fc, 0x6eb3c, 0xcb7ac]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    assert int(im.disasm(0x16f54, 0x16f58)[0]['literal']['u32'], 16) == 0x16ae4
    entry_callers = im.branch_candidates([0x50734])['0x00050734']
    assert [int(r['vma'], 16) for r in entry_callers] == EXPECTED_ENTRY_CALLERS
    known_gui_candidates = im.branch_candidates(KNOWN_GUI_TARGETS)
    local_gui_edges = {
        target: [r for r in rows if 0x50734 <= int(r['vma'], 16) < 0x512e0]
        for target, rows in known_gui_candidates.items()
    }
    assert all(not rows for rows in local_gui_edges.values())
    data = dict(
        scope='Status 0x0f at five fixed-slot direct callers, plus four direct entry callers of 0x50734; no transitive closure.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors, direct_0x50734_entry_callers=entry_callers,
        known_gui_targets=[f'0x{x:08x}' for x in KNOWN_GUI_TARGETS],
        direct_known_gui_edges_inside_0x50734=local_gui_edges,
        windows={
            'tiny_callback': im.disasm(0x16ae4, 0x16b00),
            'pointer_registration': im.disasm(0x16f4c, 0x16fa8),
            'status_helper': im.disasm(0x11ba14, 0x11ba20),
            'four_wait_returns': [im.disasm(a, a+0x14) for a in
                                  (0x5079c, 0x50c30, 0x50cb0, 0x510b8)],
            'common_return': im.disasm(0x512ac, 0x512e0),
            'four_entry_caller_continuations': [im.disasm(a, a+0x14) for a in EXPECTED_ENTRY_CALLERS],
            'caller_overwriters': im.disasm(0x19a88, 0x19a98)
                                  + im.disasm(0xe18e8, 0xe18f8)
                                  + im.disasm(0x57a8, 0x57b0),
        },
        derived={
            '0x16ae4_on_0x0f': 'returns 0 via 0x140ac',
            'four_0x50734_mode20_calls_on_0x0f': '0x11ba14 makes 0x0f-0x0e=1, cmp #1 sets LS, direct branch to 0x512d4 returns saved 0x0f',
            'direct_entry_callers_on_0x0f': 'each of four overwrites r0 before using the returned status (0x19a88, 0xe18e8, 0x57a8, 0xcb7b0)',
        },
        limitations=[
            'The result applies only to return 0x0f from the second mask wait and the five fixed-slot direct mode-0x20 calls.',
            'The 0x16ae4 function pointer is registered indirectly elsewhere; consequences of its return 0 are not traced.',
            'The four direct entry callers of 0x50734 are not an exhaustive census of indirect or interior-entry calls.',
            'Nested effects before each wait and other asynchronous consumers of the flag are not excluded.',
            'No active screen, raw callback or GUI event has been measured on a camera.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('five fixed-slot 0x0f continuations verified')


if __name__ == '__main__':
    main()
