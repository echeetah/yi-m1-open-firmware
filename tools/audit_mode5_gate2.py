#!/usr/bin/env python3
"""Bounded read-only check of the mode-5 gate's direct setter callers."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha

GATE = 0xc09b4bbc
CALLERS = [
    0x2b0d0, 0xb19d4, 0xb1ce4, 0xb1cf4, 0xb1d50,
    0xb33ac, 0xb365c, 0xb366c, 0xc19ac, 0xc19e0,
    0xc1a28, 0xc1aa0, 0xc1ae0, 0xc1b44, 0xc1ce8,
    0x1098fc, 0x3fd7e0,
]
ANCHORS = {
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0x18b78: ('ldr', 'r0, [r2]'),
    0xb3f04: ('ldr', 'r2, [pc, #0x7c]'),
    0xb3f08: ('b', '#0x18b70'),
    0x355660: ('mov', 'r1, #7'),
    0x355664: ('mov', 'r0, #0'),
    0x35566c: ('mov', 'r1, #6'),
    0x355670: ('mov', 'r0, #1'),
    0x34ed78: ('mov', 'r4, #0'),
    0x34ed7c: ('mov', 'r0, r4'),
    0x3ff6b8: ('mov', 'r4, r0'),
    0x3ff6bc: ('mov', 'r0, #0'),
    0x2b0cc: ('bl', '#0x355660'),
    0xb19d0: ('bl', '#0x355660'),
    0xb1ce0: ('bl', '#0x355660'),
    0xb33a8: ('bl', '#0x34ed78'),
    0xb3658: ('bl', '#0x3ff6b8'),
    0xb3668: ('bl', '#0x355660'),
    0xc1a9c: ('bl', '#0x3ff6b8'),
    0xc1adc: ('bl', '#0x3ff6b8'),
    0xc1b40: ('bl', '#0x3ff6b8'),
    0xc1ce4: ('bl', '#0x355660'),
    0x1098f8: ('bl', '#0x355660'),
    0x150e38: ('str', 'r0, [r4]'),
    0x150e3c: ('mov', 'r0, #1'),
    0xfa78: ('mov', 'r1, #2'),
    0xfa7c: ('mov', 'r0, #1'),
    0xc19d4: ('mov', 'r5, #5'),
    0xc19d8: ('str', 'r5, [r4]'),
    0xc19dc: ('bl', '#0xfa78'),
    0xc19e0: ('bl', '#0xb3f04'),
    0xc19e8: ('mov', 'r0, #1'),
    0xc19ec: ('strb', 'r0, [r1, #0xc]'),
    0xc19f8: ('mov', 'r0, r5'),
    0xc19fc: ('bl', '#0xb4cf0'),
    0xb1cf0: ('bl', '#0x35566c'),
    0xb1cf4: ('bl', '#0xb3f04'),
    0xb1d4c: ('bl', '#0x35566c'),
    0xb1d50: ('bl', '#0xb3f04'),
    0xc19a8: ('bl', '#0x150e38'),
    0xc19ac: ('bl', '#0xb3f04'),
    0x3fd7d8: ('mov', 'r1, #4'),
    0x3fd7dc: ('mov', 'r0, #1'),
    0x3fd7e0: ('bl', '#0xb3f04'),
    0xc1a24: ('bl', '#0x355660'),
    0xc1a28: ('bl', '#0xb3f04'),
    0xc1a2c: ('cmp', 'r0, #2'),
    0xc1a30: ('popne', '{r0, r4, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    assert im.u32(GATE) == 6
    assert int(im.disasm(0xb3f04, 0xb3f08)[0]['literal']['u32'], 16) == GATE
    callers = im.branch_candidates([0xb3f04])['0x000b3f04']
    assert [int(row['vma'], 16) for row in callers] == CALLERS
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        anchors.append(row)
    result = {
        'scope': 'all direct branches to 0xb3f04; computed aliases and indirect callers are outside this census',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'gate_initial_span': im.span(GATE, 4),
        'direct_callers': callers,
        'direct_setter_classification': {
            'value_2_after_selector_2': ['0x000c19e0'],
            'value_6': ['0x000b1cf4', '0x000b1d50'],
            'value_4': ['0x003fd7e0'],
            'value_0_or_3_after_selector_0_or_3': ['0x000c19ac'],
            'read_only_r0_zero': [f'0x{pc:08x}' for pc in CALLERS
                                  if pc not in (0xc19e0, 0xb1cf4, 0xb1d50,
                                                0x3fd7e0, 0xc19ac)],
        },
        'anchors': anchors,
        'conclusion': 'The shown direct value-2 store to c09b4bbc is downstream of already entering selector-2 mode-5 branch. This does not independently establish a selector-2 trigger from initial words selector=5 and gate=6.',
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(anchors),
                      'direct_callers': len(callers)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
