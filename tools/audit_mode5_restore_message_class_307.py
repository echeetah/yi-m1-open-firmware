#!/usr/bin/env python3
"""Bounded read-only audit of messages that enter the preference restore tail."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x203e4: ('push', '{r1, r2, r4, r5, r6, r7, r8, sl, fp, lr}', None),
    0x203e8: ('mov', 'fp, r0', None),
    0x20578: ('cmp', 'r0, #2', None),
    0x2057c: ('ldrbeq', 'r0, [fp, #2]', None),
    0x20580: ('cmpeq', 'r0, #1', None),
    0x20584: ('ldrbeq', 'r0, [fp, #3]', None),
    0x20588: ('cmpeq', 'r0, #0xb', None),
    0x20594: ('bleq', '#0x2f6e50', None),
    0x206ac: ('ldr', 'sl, [pc, #0x160]', '0xc1403a39'),
    0x206b0: ('ldrb', 'r0, [sl]', None),
    0x206b4: ('cmp', 'r0, #0xff', None),
    0x206b8: ('moveq', 'r0, #3', None),
    0x206bc: ('strbeq', 'r0, [sl]', None),
    0x206c8: ('ldrb', 'r0, [sl]', None),
    0x206cc: ('cmp', 'r0, #3', None),
    0x206d0: ('ldrbeq', 'r0, [fp, #2]', None),
    0x206d4: ('cmpeq', 'r0, #1', None),
    0x206d8: ('bne', '#0x208f4', None),
    0x206dc: ('ldrb', 'r0, [fp, #3]', None),
    0x206e0: ('cmp', 'r0, #0xb', None),
    0x206e4: ('cmpne', 'r0, #8', None),
    0x206e8: ('bne', '#0x208f4', None),
    0x208f4: ('mov', 'r0, r4', None),
    0x2090c: ('mov', 'r0, r4', None),
    0x20910: ('bl', '#0xb0ae8', None),
    0x25db4: ('bl', '#0x203e4', None),
    0x25dbc: ('bl', '#0xaa618', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    anchors = {}
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == literal, (hex(pc), row)
        anchors[hex(pc)] = row
    # Within the examined prefix the own direct conditional branches remain inside
    # the function; external callees can still block, fail, or modify the record.
    prefix = im.disasm(0x203e4, 0x206d0)
    own_branches = []
    for row in prefix:
        m = row['mnemonic']
        if m.startswith('b') and not m.startswith('bl') and row['operands'].startswith('#0x'):
            target = int(row['operands'][1:], 16)
            assert 0x203e4 <= target <= 0x206d0, row
            own_branches.append(row)
        assert not (m.startswith('pop') and 'pc' in row['operands'])
        assert not (m in ('bx', 'mov') and 'pc' in row['operands'])
    assert len(own_branches) >= 10
    tail = im.disasm(0x208f4, 0x20914)
    assert all(not (r['mnemonic'].startswith('b') and not r['mnemonic'].startswith('bl'))
               for r in tail)
    assert 1 not in (8, 11) and 4 not in (8, 11)
    result = {
        'scope': 'conditional message dispatch from record types (1,1) and (1,4) to shared b0ae8 restore tail',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'prefix_own_direct_branches': own_branches,
        'conditional_flow': [
            '203e4 retains record pointer in fp; its own direct branches before 206d0 do not exit the function.',
            'At 206c8-d8, if state !=3 or type !=1, execution branches to shared tail 208f4.',
            'If state==3 and type==1, subcode 1 or 4 fails the 11/8 special-case test at 206e0-e8 and branches to 208f4.',
            '208f4-20910 reaches b0ae8 after intermediate calls, conditional on their normal returns.',
            'The outer 25db4 call to 203e4 precedes 25dbc call to aa618 for the same record pointer under normal return.',
        ],
        'limits': [
            'No delivery of record (1,1) or (1,4) at cold boot has been observed.',
            'Nested functions can alter the record, state, preference byte, or control flow; the audit is not a full dynamic trace.',
            'Reaching b0ae8 does not itself request backend 5; a separate event and later guards are still required.',
            'No camera or firmware execution was performed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
