#!/usr/bin/env python3
"""Read-only cross-check of the dialog's two conditional confirmation routes."""

import itertools
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x150244: ('cmp', 'r7, #1'),
    0x150248: ('beq', '#0x150260'),
    0x15024c: ('bl', '#0x14b858'),
    0x150250: ('cmp', 'r0, #0'),
    0x150254: ('bne', '#0x150260'),
    0x150258: ('bl', '#0x150b84'),
    0x15025c: ('beq', '#0x150284'),
    0x150260: ('cmp', 'r6, #3'),
    0x150264: ('beq', '#0x150284'),
    0x15027c: ('bne', '#0x150818'),
    0x150280: ('b', '#0x15038c'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe70: ('cmp', 'r0, #1'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
    0x14fe78: ('cmpne', 'r0, #1'),
    0x14fe7c: ('bne', '#0x150060'),
    0x14fe8c: ('ldr', 'r0, [r6, #0x4d8]'),
    0x14fe90: ('cmp', 'r0, #1'),
    0x14fe94: ('cmpeq', 'r4, #1'),
    0x14fe98: ('bne', '#0x14fec8'),
    0x14fec4: ('b', '#0x150024'),
    0x14ffec: ('ldr', 'r0, [r6, #0x4d8]'),
    0x14fff0: ('cmp', 'r0, #1'),
    0x14fff4: ('bne', '#0x150030'),
    0x150028: ('bl', '#0x163de8'),
    0x150054: ('bl', '#0x273f0'),
    0x1507c8: ('streq', 'r0, [r1, #0x24]'),
    0x18611c: ('ldr', 'ip, [pc, #0x14c]'),
    0x186124: ('ldr', 'r2, [ip, #4]'),
    0x186128: ('cmp', 'r2, #1'),
    0x18612c: ('cmpne', 'r2, #3'),
    0x186144: ('blne', '#0x186000'),
    0x185f74: ('ldr', 'r1, [pc, #0x33c]'),
    0x185f84: ('ldr', 'r4, [pc, #0x2f0]'),
    0x185fe0: ('moveq', 'r0, #1'),
    0x185fe4: ('bleq', '#0x14fe54'),
}


def fmt(value):
    return f'0x{value:08x}'


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (pc, row, expected)
        anchors.append(row)
    assert image.disasm(0x150284, 0x150288)[0]['literal']['u32'] == fmt(0xc1433f70)
    assert image.disasm(0x14fe60, 0x14fe64)[0]['literal']['u32'] == fmt(0xc1433f70)
    assert image.disasm(0x18611c, 0x186120)[0]['literal']['u32'] == fmt(0xc15579d4)
    assert image.disasm(0x185f74, 0x185f78)[0]['literal']['u32'] == fmt(0xc09cd0a8)
    assert image.disasm(0x185f84, 0x185f88)[0]['literal']['u32'] == fmt(0xc15579d8)

    rows = []
    for a_is_one, b_nonzero, c_not_one, g_is_one, h_is_one in itertools.product((False, True), repeat=5):
        direct = a_is_one or b_nonzero or c_not_one
        if not direct:
            continuation = 'screen_branch_or_earlier_return'
        elif h_is_one:
            continuation = 'call_0x163de8_with_own_gate'
        elif g_is_one:
            continuation = 'call_0x273f0'
        else:
            continuation = 'inner_guard_early_exit'
        rows.append(dict(A_eq_1=a_is_one, B_ne_0=b_nonzero,
                         C_ne_1=c_not_one, G_eq_1=g_is_one,
                         H_eq_1=h_is_one, direct_0x14fe54_1=direct,
                         local_continuation=continuation))
    counts = {kind: sum(row['local_continuation'] == kind for row in rows)
              for kind in sorted({row['local_continuation'] for row in rows})}
    assert len(rows) == 32
    assert counts == {'call_0x163de8_with_own_gate': 14,
                      'call_0x273f0': 7,
                      'inner_guard_early_exit': 7,
                      'screen_branch_or_earlier_return': 4}, counts
    assert all(not row['direct_0x14fe54_1'] for row in rows
               if not row['A_eq_1'] and not row['B_ne_0'] and not row['C_ne_1'])

    result = dict(
        scope='Boolean control-flow reconciliation for saved subtype-5 UUID index 0, r6=0, normal helper returns and stable gate values; not firmware execution',
        manifest_sha256=sha((image.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        predicates=dict(A='[c1514a28] == 1', B='[c1514a14] != 0',
                        C='[c09c1c5c] != 1', G='[c1433f94] == 1',
                        H='[c1434448] == 1',
                        direct='A or B or C', inner='G or H',
                        GUI_direct_gates=['[c09cd0a8] == 1', '[c15579d8] == 1'],
                        geometry_word='c15579dc, not a third direct GUI gate'),
        state_count=len(rows), continuation_counts=counts, states=rows,
        limitations=[
            'Rows model chosen branches, not reachability of their premises on a camera.',
            '0x1508a0 and 0x150934 may have additional effects; normal return and relevant stable state are assumed.',
            'With A/B/C false the later 0x1862fc screen call has further guards, so the label permits an earlier return.',
            'A call to 0x163de8 or 0x273f0 does not prove durable storage, pairing, or notification.',
            'GUI route also needs a matching event, active descriptor, widget hit and other branch conditions.',
            'No raw physical-button to GUI-event bridge or live RAM observation is supplied.'
        ])
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} anchors; {len(rows)} symbolic states; continuations {counts}')


if __name__ == '__main__':
    main()
