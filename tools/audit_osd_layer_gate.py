#!/usr/bin/env python3
"""Read-only ARM-byte audit of the 0x1165e0 -> 0x38788 OSD mask gate."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    expected = {
        0x1165e0: ('b', '#0x38788'),
        0x38788: ('push', '{r4, lr}'),
        0x3878c: ('ldr', 'r1, [pc, #0x160]'),
        0x38790: ('subs', 'r0, r0, #1'),
        0x38794: ('blo', '#0x387b8'),
        0x38798: ('beq', '#0x387d4'),
        0x3879c: ('cmp', 'r0, #2'),
        0x387a0: ('blo', '#0x387e0'),
        0x387a4: ('mvnne', 'r0, #0'),
        0x387a8: ('pophi', '{r4, pc}'),
        0x387ac: ('bl', '#0x38988'),
        0x387b0: ('and', 'r4, r0, #0x36'),
        0x387b8: ('ldr', 'r0, [pc, #0x138]'),
        0x387bc: ('ldrb', 'r4, [r0]'),
        0x387c0: ('ldrb', 'r0, [r1]'),
        0x387c4: ('bic', 'r4, r4, r0'),
        0x387c8: ('bl', '#0x2151ec'),
        0x387cc: ('bl', '#0x38954'),
        0x387d4: ('bl', '#0x38988'),
        0x387d8: ('and', 'r4, r0, #0x3f'),
        0x387e0: ('bl', '#0x38988'),
        0x387e4: ('and', 'r4, r0, #9'),
        0x387e8: ('bl', '#0x2151ec'),
        0x387ec: ('orr', 'r0, r0, r4'),
        0x387f0: ('bl', '#0x2152d8'),
        0x387f4: ('b', '#0x107c0'),
        0x38954: ('mvn', 'r0, r0'),
        0x38958: ('orr', 'r4, r0, r4'),
        0x3895c: ('mvn', 'r0, r4'),
        0x38960: ('and', 'r0, r0, #0x3f'),
        0x38930: ('ldrb', 'r1, [r2]'),
        0x38934: ('and', 'r1, r1, #0xf7'),
        0x38938: ('strb', 'r1, [r2]'),
        0x38970: ('orr', 'r0, r0, #8'),
        0x3897c: ('strb', 'r4, [r0]'),
        0x38988: ('ldrb', 'r0, [r1]'),
        0x3898c: ('mvn', 'r0, r0'),
        0x2152d8: ('push', '{r4, r5, lr}'),
        0x2152dc: ('mov', 'r4, r0'),
        0x2152e0: ('bl', '#0x2151ec'),
        0x2152f0: ('and', 'r0, r0, #0xff'),
        0x215314: ('cmp', 'r4, r5'),
        0x215324: ('and', 'r0, r4, #7'),
        0x215390: ('mov', 'r0, r4'),
        0x215394: ('bl', '#0x21b864'),
        0x215398: ('mov', 'r0, r4'),
        0x21539c: ('bl', '#0x21b73c'),
        0x2153ac: ('bl', '#0x195928'),
        0x2153b0: ('mov', 'r0, #0'),
        0x107c0: ('mov', 'r0, #0'),
        0x107c4: ('pop', '{r4, pc}'),
        0x34ba8: ('mov', 'r0, #1'),
        0x34bac: ('bl', '#0x1165e0'),
        0x34bec: ('mov', 'r0, #0'),
        0x34bf0: ('bl', '#0x1165e0'),
    }
    anchors = []
    for address, decoded in expected.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == decoded, row
        anchors.append(row)
    assert im.u32(0x3878c + 8 + 0x160) == 0xc150b43c
    assert im.u32(0x387b8 + 8 + 0x138) == 0xc09b0cea
    assert im.read(0xc09b0cea, 1) == b'\x3f'
    try:
        im.location(0xc150b43c)
    except ValueError:
        runtime_b_not_in_saved_sections = True
    else:
        raise AssertionError('runtime B unexpectedly in saved sections')
    callers = im.branch_candidates([0x1165e0, 0x38788, 0x2152d8])
    assert len(callers['0x001165e0']) == 86
    assert [r['vma'] for r in callers['0x00038788']] == ['0x001165e0']
    assert [r['vma'] for r in callers['0x002152d8']] == [
        '0x000386ec', '0x0003875c', '0x000387f0', '0x0003889c',
        '0x000388e4', '0x00213bd0', '0x00213c5c', '0x0021591c',
        '0x002159c8']
    known = {r['vma'] for r in callers['0x001165e0']}
    assert {'0x00034bac', '0x00034bf0', '0x00038858'} <= known
    windows = {
        'gate': im.disasm(0x38788, 0x387f8),
        'mask_helpers': im.disasm(0x38920, 0x38994),
        'downstream_prefix': im.disasm(0x2152d8, 0x2153b8),
        'hdmi_local': im.disasm(0x34b88, 0x34bfc),
    }
    def selector_zero(s, a, b):
        return (s & ~(a & ~b)) & 0x3f
    assert selector_zero(0x3f, 0x3f, 0x00) == 0x00
    assert selector_zero(0x3f, 0x3f, 0x3f) == 0x3f
    result = {
        'classification': 'static SHA-verified ARM bytes; no target execution',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'initial_A': im.span(0xc09b0cea, 1),
        'runtime_B_unmapped_in_saved_sections': runtime_b_not_in_saved_sections,
        'direct_branch_candidates': callers,
        'selector_zero_symbolic_examples_not_runtime_observations': [
            {'S': '0x3f', 'A': '0x3f', 'B': '0x00', 'out': '0x00'},
            {'S': '0x3f', 'A': '0x3f', 'B': '0x3f', 'out': '0x3f'},
        ],
        'windows': windows,
        'symbolic_contract': {
            'A': 'runtime byte [0xc09b0cea]; saved initial byte 0x3f, mutable',
            'B': 'runtime byte [0xc150b43c]; no saved-section value',
            'S': 'return of 0x2151ec at the selected callsite',
            'argument_0': '(S & ~(A & ~B)) & 0x3f',
            'argument_1': 'S | ((~B) & 0x3f)',
            'argument_2': 'S | ((~B) & 0x09)',
            'argument_3': 'S | ((~B) & 0x36)',
            'argument_4_and_above': 'return 0xffffffff before 0x2152d8',
            'accepted_route': 'transformed mask is passed to 0x2152d8; physical plane effect not proved',
        },
        'limits': ['direct ARM branch scan does not cover indirect callers',
                   'eight of nine direct calls to 0x2152d8 bypass 0x38788',
                   'saved initial A and runtime B/S do not establish active HDMI state',
                   'downstream 0x2152d8 is not yet traced to physical MMIO'],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(f"checked {len(anchors)} instruction anchors; "
          f"{len(callers['0x001165e0'])} direct callers")


if __name__ == '__main__':
    main()
