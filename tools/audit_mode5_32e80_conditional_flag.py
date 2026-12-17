#!/usr/bin/env python3
"""Read-only byte-anchored audit of the conditional flag path in 0x32e80."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'guard_dispatch': (0x32e98, 0x32eb8),
    'flag_wrappers': (0x8c314, 0x8c328),
    'flag_reader': (0xf48c, 0xf494),
    'setter_bridge': (0x1e130, 0x1e138),
    'byte_setter': (0x1a414, 0x1a41c),
    'predicate_own_body': (0x2d398, 0x2d434),
    'predicate_initializer': (0x3a298c, 0x3a2998),
    'predicate_direct_reader': (0x8d920, 0x8d930),
    'fixed_arguments': (0x126180, 0x12618c),
    'flag_wrapper': (0x86160, 0x86168),
    'conditional_store': (0x18b70, 0x18b80),
    'mode_predicate_wrapper': (0xa1acc, 0xa1ae0),
    'mode_predicate_initial': (0x28ff4, 0x29000),
    'mode_predicate_byte_select': (0x1b264, 0x1b294),
    'mode_predicate_return': (0x168f4, 0x168fc),
    'mode_predicate_result': (0xe2e8, 0xe2f0),
    'byte_return': (0x1a6b0, 0x1a6b8),
}

ANCHORS = {
    0x32e98: ('bl', '#0x2d398'),
    0x32e9c: ('cmp', 'r0, #0'),
    0x32ea0: ('bne', '#0x32eb0'),
    0x32ea4: ('bl', '#0x8c314'),
    0x32ea8: ('cmp', 'r0, #1'),
    0x32eac: ('bleq', '#0x8c31c'),
    0x8c314: ('ldr', 'r1, [pc, #0xac8]'),
    0x8c318: ('b', '#0xf48c'),
    0x8c31c: ('ldr', 'r1, [pc, #0xac0]'),
    0x8c320: ('mov', 'r2, #0'),
    0x8c324: ('b', '#0x1e130'),
    0xf48c: ('ldrb', 'r0, [r1]'),
    0xf490: ('bx', 'lr'),
    0x1e130: ('mov', 'r0, r2'),
    0x1e134: ('b', '#0x1a414'),
    0x1a414: ('strb', 'r0, [r1]'),
    0x1a418: ('bx', 'lr'),
    0x2d3ac: ('ldr', 'sl, [pc, #0x424]'),
    0x2d3b8: ('ldrb', 'r0, [sl]'),
    0x2d3f0: ('ldrbeq', 'r0, [sl]'),
    0x2d404: ('ldrbeq', 'r0, [sl]'),
    0x2d42c: ('mov', 'r0, r4'),
    0x2d430: ('pop', '{r4, r5, r6, r7, sl, pc}'),
    0x3a298c: ('mov', 'r4, #0'),
    0x3a2990: ('mov', 'r6, r4'),
    0x3a2994: ('mov', 'pc, lr'),
    0x8d920: ('ldr', 'r1, [pc, #0xb54]'),
    0x8d924: ('ldr', 'r0, [r1, #0x30]'),
    0x126180: ('mov', 'r1, #0'),
    0x126184: ('mov', 'r0, #2'),
    0x86160: ('ldr', 'r2, [pc, #0x958]'),
    0x86164: ('b', '#0x18b70'),
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0x18b78: ('ldr', 'r0, [r2]'),
    0x18b7c: ('bx', 'lr'),
    0xa1acc: ('push', '{r4, lr}'),
    0xa1ad0: ('bl', '#0x28ff4'),
    0xa1ad4: ('bl', '#0x1b264'),
    0xa1ad8: ('cmp', 'r0, #6'),
    0xa1adc: ('b', '#0x168f4'),
    0x28ff4: ('mov', 'r4, #0'),
    0x28ff8: ('mov', 'r0, #1'),
    0x1b264: ('ldr', 'r1, [pc, #0x3e0]'),
    0x1b268: ('ldrb', 'r1, [r1, #0xa9]'),
    0x1b278: ('ldreq', 'r0, [pc, #0x3c4]'),
    0x1b27c: ('ldrbeq', 'r1, [r0]'),
    0x1b288: ('ldreq', 'r0, [pc, #0x3b8]'),
    0x1b28c: ('ldrbeq', 'r1, [r0]'),
    0x1b290: ('b', '#0x1a6b0'),
    0x1a6b0: ('mov', 'r0, r1'),
    0x168f4: ('moveq', 'r4, #1'),
    0x168f8: ('b', '#0xe2e8'),
    0xe2e8: ('mov', 'r0, r4'),
    0xe2ec: ('pop', '{r4, pc}'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    windows = {name: im.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    assert rows[0x8c314]['literal']['u32'] == '0xc14c8df2'
    assert rows[0x8c31c]['literal']['u32'] == '0xc14c8df2'
    assert rows[0x2d3ac]['literal']['u32'] == '0xc14c7b34'
    assert rows[0x8d920]['literal']['u32'] == '0xc1401074'
    assert rows[0x86160]['literal']['u32'] == '0xc150fb88'
    assert rows[0x1b264]['literal']['u32'] == '0xc1401074'
    assert rows[0x1b278]['literal']['u32'] == '0xc140ebe8'
    assert rows[0x1b288]['literal']['u32'] == '0xc140ec94'
    predicate = windows['predicate_own_body']
    assert all(not row['mnemonic'].startswith(('str', 'stm')) for row in predicate)
    evidence = {
        'scope': 'only direct conditional path 32e98..32eb0 and own body of 2d398',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'coherent_conditional_state': {
            'initial': {'return_2d398': 0, 'byte_c14c8df2': 1},
            'read_by_8c314': 1,
            'write_by_8c31c': {'address': '0xc14c8df2', 'value': 0},
            'required_assumptions': 'normal helper returns; no intervening concurrent write to c14c8df2',
        },
        'read_only_subroute': '2d3d8 calls 126180 (r0=2,r1=0), then 2d3dc calls 86160; 18b70 conditional store requires r0=1 and is skipped, so this call reads c150fb88',
        'mode_predicate_a1acc': 'starts r4=0,r0=1; reads byte c140111d and substitutes byte c140ebe8 when 8, or c140ec94 when 11; returns 1 iff selected byte equals 6, otherwise 0; no store on this direct chain',
        'different_addresses': {
            'conditional_flag': '0xc14c8df2',
            'preference': '0xc1401178',
            'identity_gate': '0xc09b4bbc',
        },
        'limits': [
            'The value of 2d398 at runtime is not known. Its own body has no direct str/stm; a1acc, 8d920 and 126180->86160 are classified here, while 9fa68 and other callees remain unclassified.',
            'The other calls in 32e80, including 2b1bc -> 395ea8 -> 198d64, are not covered here.',
            'This does not prove that preference=1 survives the complete late guard or that backend mode 5 runs.',
            'No camera state or execution was observed.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'conditional_flag': '0xc14c8df2'}))


if __name__ == '__main__':
    main()
