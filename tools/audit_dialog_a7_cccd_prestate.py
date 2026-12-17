#!/usr/bin/env python3
"""Read-only local branch model for ...a7 CCCD value 1 and prior record state."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1f2064: ('add', 'r0, r5, #0x28'),
    0x1f2068: ('bl', '#0x1f0918'),
    0x1f206c: ('mov', 'sl, r0'),
    0x1f2070: ('ldrb', 'r0, [r7, #0x11]'),
    0x1f2074: ('mov', 'fp, #0x80'),
    0x1f2078: ('tst', 'r0, #0x10'),
    0x1f207c: ('beq', '#0x1f20d8'),
    0x1f2080: ('cmp', 'sl, #1'),
    0x1f2084: ('bhi', '#0x1f20d8'),
    0x1f2088: ('ldr', 'r1, [pc, #0x324]'),
    0x1f208c: ('mov', 'fp, #0'),
    0x1f2090: ('strh', 'r1, [sp, #0x12]'),
    0x1f2094: ('cmp', 'sl, #1'),
    0x1f2098: ('ldr', 'r0, [r7, #0x28]'),
    0x1f209c: ('moveq', 'sb, #1'),
    0x1f20a0: ('movne', 'sb, #0'),
    0x1f20a4: ('cmp', 'r0, sb'),
    0x1f20a8: ('beq', '#0x1f20d8'),
    0x1f20d0: ('bl', '#0x1d90a8'),
    0x1f20d4: ('str', 'sb, [r7, #0x28]'),
    0x1f20d8: ('ldrb', 'r0, [r7, #0x11]'),
    0x1f20dc: ('tst', 'r0, #0x20'),
    0x1f20e0: ('beq', '#0x1f2148'),
    0x1f2160: ('ldr', 'r0, [pc, #0x24c]'),
    0x1f2164: ('ldrh', 'r1, [sp, #0x12]'),
    0x1f2168: ('cmp', 'r1, r0'),
    0x1f2170: ('ldreq', 'r0, [r7, #0x28]'),
    0x1f2178: ('streq', 'r0, [r6, #0x20]'),
    0x1f2190: ('ldrh', 'r1, [sp, #0x12]'),
    0x1f2198: ('strh', 'r1, [r0]'),
    0x1f21a8: ('cmp', 'fp, #0'),
    0x1f21ac: ('beq', '#0x1f2284'),
    0x1f2284: ('ldr', 'r2, [r4, #0x268]'),
    0x1f2288: ('ldr', 'r1, [r4, #0x264]'),
    0x1f2290: ('ldrh', 'r0, [r0]'),
    0x1f2294: ('bl', '#0x19f718'),
    0x1f0918: ('ldrb', 'r1, [r0, #1]'),
    0x1f0920: ('orr', 'r0, r0, r1, lsl #8'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert im.disasm(0x1f2088,0x1f208c)[0]['literal']['u32'] == '0x00002305'
    assert im.disasm(0x1f2160,0x1f2164)[0]['literal']['u32'] == '0x00002305'
    a7 = im.span(0xc09c3828+6*0x1c,0x1c)
    assert im.u32(0xc09c3828+6*0x1c+0x14) == 0x10
    cases = []
    for prior in (0,1,2):
        cccd_value = 1
        sb = 1 if cccd_value == 1 else 0
        do_update = prior != sb
        state_after = sb if do_update else prior
        assert state_after == 1
        cases.append({'prior_record_plus_0x28': prior, 'cccd_value': cccd_value,
                      'calls_0x1d90a8': do_update, 'record_plus_0x28_after': state_after,
                      'event_id_at_0x1f2198': '0x2305', 'event_plus_0x20': state_after,
                      'fp_before_0x1f21a8': 0, 'reaches_0x19f718_if_helpers_return': True})
    result = {
        'scope': 'Local ...a7 property-0x10 CCCD=1 handler across prior record+0x28 states 0/1/2',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'saved_a7_row': a7, 'anchors': anchors, 'cases': cases,
        'limits': [
            'Assumes the ...a7 runtime record has property byte 0x10 and the incoming CCCD bytes decode to 1.',
            'The branch is conditional on outer GATT parsing, record/descriptor-handle lookup, normal helper returns, and dispatch delivery.',
            'An event with ID 0x2305 and value 1 is not proof that it reaches the later subtype-6 GUI handler or works before first pairing.',
            'No live camera state, ATT permission result, or client timing is measured.'
        ]
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; CCCD=1 yields local 0x2305/value 1 for prior state 0/1/2')


if __name__ == '__main__':
    main()
