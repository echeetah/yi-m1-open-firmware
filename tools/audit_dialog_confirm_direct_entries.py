#!/usr/bin/env python3
"""Bounded read-only census of direct A32 entries to pairing confirmation."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


TARGET = 0x14fe54
CALLS = {0x150390: 'bl', 0x185f14: 'bleq', 0x185fac: 'bl', 0x185fe4: 'bleq'}
ANCHORS = {
    0x14976c: ('push', '{r4, r5, lr}'),
    0x3fe510: ('mov', 'r5, r0'),
    0x3fe514: ('mov', 'r4, r1'),
    0x1497ac: ('cmp', 'r4, #0xa00'),
    0x1497b0: ('bne', '#0x1497c0'),
    0x1497b8: ('bl', '#0x185f30'),
    0x185f38: ('bl', '#0x150f40'),
    0x185f3c: ('cmp', 'r0, #0'),
    0x185f40: ('beq', '#0x185f50'),
    0x185f50: ('ldr', 'r0, [pc, #0x344]'),
    0x185f54: ('bl', '#0x185edc'),
    0x185edc: ('str', 'lr, [sp, #-4]!'),
    0x185f04: ('bl', '#0x149cc0'),
    0x185f08: ('bl', '#0x14f700'),
    0x14f700: ('ldr', 'r0, [pc, #0x184]'),
    0x14f704: ('bx', 'lr'),
    0x185f0c: ('ldr', 'r0, [r0, #0x3c]'),
    0x185f10: ('bl', '#0xf6764'),
    0xf6764: ('cmp', 'r0, #1'),
    0xf6768: ('moveq', 'r0, #1'),
    0xf676c: ('mov', 'pc, lr'),
    0x185f14: ('bleq', '#0x14fe54'),
    0x14f958: ('ldr', 'r4, [pc, #-0xd4]'),
    0x14f9b8: ('mov', 'r5, #1'),
    0x14f9bc: ('str', 'r5, [r4, #0x4d8]'),
    0x14f9c0: ('mov', 'r0, r5'),
    0x14f9c4: ('bl', '#0x1862fc'),
    0x14f9c8: ('str', 'r5, [r4, #0x3c]'),
    0x150284: ('ldr', 'r4, [pc, #0x6c]'),
    0x1502b0: ('subs', 'r6, r6, #0'),
    0x1502b4: ('beq', '#0x150300'),
    0x150300: ('bl', '#0x163a64'),
    0x150308: ('bne', '#0x15023c'),
    0x150320: ('cmp', 'r0, #0'),
    0x150324: ('bne', '#0x1503cc'),
    0x150368: ('cmp', 'r7, #1'),
    0x15036c: ('beq', '#0x15037c'),
    0x150370: ('bl', '#0x14b858'),
    0x150378: ('beq', '#0x150398'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x1503c0: ('mov', 'r0, #1'),
    0x1503c4: ('str', 'r0, [r4, #0x3c]'),
    0x185f70: ('push', '{r0, r1, r4, r5, lr}'),
    0x185f74: ('ldr', 'r1, [pc, #0x33c]'),
    0x185f84: ('ldr', 'r4, [pc, #0x2f0]'),
    0x185fa0: ('bl', '#0x309e58'),
    0x185fa4: ('bne', '#0x185fc4'),
    0x185fa8: ('mov', 'r0, #0'),
    0x185fac: ('bl', '#0x14fe54'),
    0x185fdc: ('bl', '#0x309e58'),
    0x309e58: ('ldr', 'r0, [r4]'),
    0x309e5c: ('cmp', 'r0, #1'),
    0x185fe0: ('moveq', 'r0, #1'),
    0x185fe4: ('bleq', '#0x14fe54'),
    0x14fe5c: ('mov', 'r4, r0'),
    0x14fe60: ('ldr', 'r6, [pc, #-0x60]'),
    0x14fe64: ('mov', 'r0, #0'),
    0x14fe68: ('str', 'r0, [r6, #0x3c]'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
    0x14fe7c: ('bne', '#0x150060'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    raw = im.branch_candidates([TARGET])[f'0x{TARGET:08x}']
    assert {int(row['vma'], 16) for row in raw} == set(CALLS)
    direct_calls = []
    for row in raw:
        pc = int(row['vma'], 16)
        decoded = im.disasm(pc, pc + 4)[0]
        assert decoded['mnemonic'] == CALLS[pc]
        assert decoded['operands'] == '#0x14fe54'
        direct_calls.append(decoded)
    pointer_bytes = struct.pack('<I', TARGET)
    exact_pointer_occurrences = {}
    for name, blob in im.blobs.items():
        hits = []
        pos = blob.find(pointer_bytes)
        while pos != -1:
            hits.append(f'0x{BASES[name]+pos:08x}')
            pos = blob.find(pointer_bytes, pos + 1)
        exact_pointer_occurrences[name] = hits
    assert all(not hits for hits in exact_pointer_occurrences.values())
    anchors = []
    for pc, expected in ANCHORS.items():
        decoded = im.disasm(pc, pc + 4)[0]
        assert (decoded['mnemonic'], decoded['operands']) == expected, (hex(pc), decoded, expected)
        anchors.append(decoded)
    for pc, value in {0x185f50: 0xc09ccc58, 0x14f700: 0xc1433f70,
                      0x14f958: 0xc1433f70, 0x150284: 0xc1433f70,
                      0x185f74: 0xc09cd0a8, 0x185f84: 0xc15579d8,
                      0x14fe60: 0xc1433f70}.items():
        assert im.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert im.u32(0xc09ccc58) == 0x1d00
    assert im.u32(0xc09ccc58 + 0x414) == 0x186118
    assert im.u32(0xc09ccc58 + 0x42c) == 0x185edc
    report = {
        'scope': 'All aligned A32 immediate B/BL encodings to 0x14fe54 in canonical text; exact target-byte copies in three canonical sections',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'direct_calls': direct_calls,
        'exact_pointer_occurrences': exact_pointer_occurrences,
        'anchors': anchors,
        'descriptor_1d00': [im.span(0xc09ccc58 + offset, 4) for offset in (0, 0x414, 0x42c)],
        'local_argument_classification': {
            '0x00150390': 'r0=1 at 0x15038c; conditional BLE ...a0 path',
            '0x00185f14': 'r0=1 only when c1433f70+0x3c equals 1; branch flags from 0xf6764',
            '0x00185fac': 'r0=0 at 0x185fa8; cannot alone mean confirm(1)',
            '0x00185fe4': 'r0=1 on EQ at 0x185fe0; EQ from 0x309e58 reading c15579d8',
        },
        'c1433fac_writers': {
            '0x0014f9c8': 'r5=1 at 0x14f9b8; occurs after 0x14f9c4 -> 0x1862fc(1) on the conditional ...dad branch',
            '0x001503c4': 'r0=1 at 0x1503c0; r4=c1433f70 at 0x150284; occurs after 0x15039c -> 0x1862fc(1) on conditional ...a0 fallback',
            '0x0014fe68': 'r0=0 at 0x14fe64; clears the field on entry to 0x14fe54',
        },
        'limits': [
            'No whole-program reachability, Thumb entry, indirect BLX, calculated branch or external code is excluded.',
            'The setup route is conditional on an outer screen 0xa00 branch, 0x150f40 result zero, and live c1433fac==1; this is not observed on camera.',
            'The two flag writers occur after screen-selection calls. No proof establishes a later 0xa00 transition or descriptor callback while the flag remains one.',
            'Call entry does not imply the internal guard passes or pairing succeeds.'
        ]
    }
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(direct_calls)} direct call encodings; {len(anchors)} anchors; no exact target pointer')


if __name__ == '__main__':
    main()
