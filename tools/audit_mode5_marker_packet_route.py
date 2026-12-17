#!/usr/bin/env python3
"""Bounded static check of the packet route to internal marker command 0xa5."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1113c0, 'push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    (0x1115a4, 'bl', '#0x113368'),
    (0x113368, 'push', '{r1, r4, r5, r6, r7, sl, lr}'),
    (0x113378, 'ldr', 'r0, [pc, #0x98]'),
    (0x113380, 'ldr', 'sl, [r0]'),
    (0x1134a0, 'bl', '#0x1131d4'),
    (0x1131dc, 'mov', 'fp, r1'),
    (0x11324c, 'mov', 'r0, fp'),
    (0x113250, 'bl', '#0x115d8c'),
    (0x115d8c, 'push', '{r1, r2, r4, r5, r6, lr}'),
    (0x115d9c, 'ldrb', 'r1, [r0]'),
    (0x115da0, 'cmp', 'r1, #0x1b'),
    (0x115e04, 'ldrb', 'r1, [r0, #1]'),
    (0x115e08, 'ldrb', 'r3, [r2]'),
    (0x115e14, 'ldrbhs', 'r2, [r2]'),
    (0x115e18, 'cmphs', 'r2, r1'),
    (0x115e24, 'add', 'r6, r0, #4'),
    (0x115e2c, 'sub', 'r1, r1, r3'),
    (0x115e30, 'ldrb', 'r3, [r0, #5]'),
    (0x115e38, 'add', 'r5, r3, r1, lsl #8'),
    (0x115e3c, 'ldrb', 'r1, [r0, #4]'),
    (0x115e48, 'ldrb', 'r0, [r0, #1]'),
    (0x115e50, 'cmp', 'r0, #0x45'),
    (0x115e54, 'bne', '#0x115e6c'),
    (0x115e6c, 'bl', '#0x17cacc'),
    (0x115e70, 'mov', 'r0, r1'),
    (0x115e74, 'cmp', 'r0, #6'),
    (0x115e80, 'add', 'r1, pc, #4'),
    (0x115e84, 'ldrb', 'r1, [r1, r0]'),
    (0x115e88, 'add', 'pc, pc, r1, lsl #2'),
    (0x115e94, 'ldrb', 'r0, [r6, #3]'),
    (0x115e98, 'ldrb', 'r1, [r6, #2]'),
    (0x115ea0, 'ldrb', 'r1, [r6, #4]'),
    (0x115ea8, 'ldrb', 'r1, [r6, #5]'),
    (0x115eb4, 'mov', 'r0, r5'),
    (0x115eb8, 'bl', '#0x10aa7c'),
    (0x17cacc, 'lsl', 'r2, r2, #0x10'),
    (0x17cad0, 'lsr', 'r2, r2, #0x10'),
    (0x10ada4, 'bl', '#0x106938'),
    (0x106950, 'streq', 'r1, [r0, #0x1d0]'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        rows.append(row)
    assert im.u32(0x113418) == 0xc14221d8
    assert im.read(0x1160a0, 8) == bytes.fromhex('4300000045000000')
    jump = im.read(0x115e8c, 7)
    assert jump == bytes.fromhex('010f19545e545e')
    assert 0x115e90 + 4 * jump[0] == 0x115e94
    targets = [0x1113c0, 0x113368, 0x1131d4, 0x115d8c, 0x10aa7c]
    callers = im.branch_candidates(targets)
    expected = {
        0x1113c0: [0x203ac, 0x124f24],
        0x113368: [0x1115a4],
        0x1131d4: [0x1134a0],
        0x115d8c: [0x113250],
        0x10aa7c: [0x115eb8],
    }
    for target, sources in expected.items():
        assert [int(x['vma'], 16) for x in callers[f'0x{target:08x}']] == sources
    previous = Path(__file__).resolve().parents[1] / 'evidence/mode5-companion-marker-command-228.json'
    assert previous.exists()
    evidence = {
        'scope': 'Exact A32 local packet parser route and necessary bytes for internal marker key 0xa5',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'previous_evidence_sha256': sha(previous.read_bytes()),
        'anchors': rows,
        'header_range_literals': im.span(0x1160a0, 8),
        'case_table': im.span(0x115e8c, 7),
        'global_buffer_pointer_literal': im.span(0x113418, 4),
        'direct_a32_callers': callers,
        'necessary_local_frame_bytes': {
            'offset_0': '0x1b', 'offset_1': '0x43', 'offset_4': '0x00',
            'offset_5': '0xa5', 'offset_6_to_9': 'little-endian 32-bit argument, 0 or 1 for setter',
        },
        'limits': [
            'Necessary parser bytes are not proof that any external transport accepts such a frame.',
            'Upstream receive length, checks, authorization, and runtime state have not been fully resolved.',
            'Only aligned direct A32 branch encodings are counted; indirect/Thumb edges remain.',
            'The reached setter writes companion marker +0x1d0, not preference byte +0x1cc.',
            'No firmware or camera code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'frame': evidence['necessary_local_frame_bytes']}))


if __name__ == '__main__':
    main()
