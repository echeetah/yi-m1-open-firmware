#!/usr/bin/env python3
"""Read-only audit of two 0x1401 callbacks before internal event 0x1121."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1ecb2c: ('ldr', 'r0, [pc, #0x21c]'),
    0x1ecb3c: ('str', 'r3, [sp, #0xc]'),
    0x1ecb44: ('mov', 'r0, sp'),
    0x1ecb48: ('bl', '#0x1ed09c'),
    0x1ed0c4: ('ldr', 'r1, [pc, #0x164]'),
    0x1ed0c8: ('ldr', 'r0, [r1, #0x434]'),
    0x1ed0d0: ('beq', '#0x1ed244'),
    0x1ed0d4: ('str', 'r0, [r4, #8]'),
    0x1ed0d8: ('ldr', 'r2, [r0, #0xc]'),
    0x1ed234: ('ldr', 'r0, [r0, #8]'),
    0x1ed238: ('mov', 'r1, r4'),
    0x1ed23c: ('blx', 'r2'),
    0x1ed244: ('ldr', 'r0, [r4]'),
    0x1ed250: ('popne', '{r4, r5, r6, pc}'),
    0x19f320: ('ldr', 'r5, [pc, #-0x1bc]'),
    0x19f328: ('ldr', 'r6, [pc, #0x2b0]'),
    0x19f360: ('str', 'r6, [r5, #0x34]'),
    0x19f364: ('add', 'r0, r5, #0x28'),
    0x19f368: ('bl', '#0x1da370'),
    0x1da390: ('ldr', 'r0, [pc, #0x5c]'),
    0x1da394: ('str', 'r4, [r0, #0x434]'),
    0x19ef3c: ('mov', 'sl, #0'),
    0x19ef50: ('ldr', 'r0, [r5]'),
    0x19ef58: ('subs', 'r1, r0, #0xe00'),
    0x19ef94: ('ldr', 'r2, [pc, #0x1dc]'),
    0x19ef98: ('subs', 'r1, r1, r2'),
    0x19efac: ('cmp', 'r1, #0xef'),
    0x19efbc: ('b', '#0x19f214'),
    0x19f214: ('cmp', 'sl, #0'),
    0x19f218: ('popeq', '{r0, r1, r2, r4, r5, r6, r7, sl, fp, pc}'),
    0x1ec5b4: ('ldr', 'fp, [r7, #0x164]'),
    0x1ec8f0: ('mov', 'r1, fp'),
    0x1ecb54: ('ldr', 'r0, [pc, #0x1f4]'),
    0x1ecb5c: ('str', 'r0, [r7, #0x24]'),
    0x1ecb70: ('mov', 'r2, #0'),
    0x1ecb74: ('bl', '#0x1ed278'),
    0x1ed2c0: ('ldr', 'r0, [r4, #0x24]'),
    0x1ed2c4: ('str', 'r0, [sp]'),
    0x1ed34c: ('ldr', 'r2, [r4, #0xc]'),
    0x1ed350: ('ldr', 'r0, [r4, #8]'),
    0x1ed358: ('blx', 'r2'),
    0x1ecc44: ('str', 'r0, [r4, #0x164]'),
    0x1da3c0: ('ldr', 'r0, [r4, #0x18]'),
    0x1da3d8: ('bl', '#0x1ecc98'),
    0x1f0ef4: ('add', 'r0, r4, #0x384'),
    0x1f0ef8: ('bl', '#0x1da3a4'),
    0x1f1458: ('ldr', 'r7, [pc, #0x1a4]'),
    0x1f1470: ('str', 'r7, [r5, #0x390]'),
    0x1f124c: ('ldr', 'r0, [r1]'),
    0x1f1254: ('subs', 'r0, r0, #0xf00'),
    0x1f1258: ('cmp', 'r0, #0x11'),
    0x1f125c: ('pophi', '{r4, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    literals = {
        'event_code': im.disasm(0x1ecb2c, 0x1ecb30)[0]['literal'],
        'dispatch_global': im.disasm(0x1ed0c4, 0x1ed0c8)[0]['literal'],
        'registered_callback': im.disasm(0x19f328, 0x19f32c)[0]['literal'],
        'registration_object': im.disasm(0x19f320, 0x19f324)[0]['literal'],
        'switch_subtract_constant': im.disasm(0x19ef94, 0x19ef98)[0]['literal'],
        'second_event_code': im.disasm(0x1ecb54, 0x1ecb58)[0]['literal'],
        'listener_callback': im.disasm(0x1f1458, 0x1f145c)[0]['literal'],
    }
    assert int(literals['event_code']['u32'], 16) == 0x1401
    assert int(literals['dispatch_global']['u32'], 16) == 0xc145421c
    assert int(literals['registered_callback']['u32'], 16) == 0x19ef38
    assert int(literals['registration_object']['u32'], 16) == 0xc1559db8
    assert int(literals['switch_subtract_constant']['u32'], 16) == 0x4fb
    assert int(literals['second_event_code']['u32'], 16) == 0x1401
    assert int(literals['listener_callback']['u32'], 16) == 0x1f1244
    assert 0xc145421c + 0x434 == 0xc1454650
    assert 0xc1559db8 + 0x28 + 0xc == 0xc1559db8 + 0x34
    assert 0x384 + 0xc == 0x390
    assert 0x1401 - 0xf00 == 0x501 > 0x11
    value = 0x1401
    trace = []
    for decrement in (0xe00, 2, 3, 2, 1, 5, 4, 0x4fb, 4, 1):
        value = (value - decrement) & 0xffffffff
        trace.append({'subtract': hex(decrement), 'result': hex(value)})
    assert value == 0xf0 and value != 0xef
    callers = im.branch_candidates([0x1da370, 0x1da3a4])
    assert [r['vma'] for r in callers['0x001da370']] == ['0x0019f368']
    assert [r['vma'] for r in callers['0x001da3a4']] == ['0x001f0ef8']
    windows = {}
    for name, start, end in (
        ('event_1401_creation', 0x1ecb10, 0x1ecb7c),
        ('dispatch_entry', 0x1ed09c, 0x1ed0e0),
        ('dispatch_callback_and_no_slot', 0x1ed234, 0x1ed278),
        ('registration', 0x19f2f0, 0x19f374),
        ('slot_writer', 0x1da370, 0x1da3a4),
        ('registered_callback_switch', 0x19ef38, 0x19efc0),
        ('registered_callback_default_exit', 0x19f210, 0x19f230),
        ('second_indirect_callback', 0x1ed2c0, 0x1ed360),
        ('listener_source', 0x1ec5ac, 0x1ec5bc),
        ('listener_head', 0x1ecc38, 0x1ecc98),
        ('listener_registration', 0x1f0e90, 0x1f0f00),
        ('listener_callback_initializer', 0x1f1410, 0x1f1484),
        ('listener_callback_range_guard', 0x1f1244, 0x1f1260),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Two 0x1401 callbacks inside 0x1ecb10 before internal event 0x1121; no implied bridge to ATT event 0x1112',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'literals': literals,
        'direct_registration_callers': callers,
        'event_0x1401_switch_arithmetic': trace,
        'windows': windows,
        'conclusion': 'With the shown registrations, 0x1ed09c invokes 0x19ef38, which returns for event 0x1401, and the later 0x1ed278 invokes 0x1f1244, which returns because 0x1401-0xf00=0x501>0x11. With an empty first slot, 0x1ed09c also returns for 0x1401.',
        'limits': [
            'The callback slot could be replaced through an indirect call to 0x1da370 or an alias not resolved here.',
            'The second listener callback could be replaced through an unexamined alias or a different object; the shown 0x1f1244 registration is conditional.',
            'Other 0x1ecb10 paths and 0x1d5718 callees can still change connection state.',
            'The event forwarded after these callbacks is 0x1121, not the 0x1112 event that selects the ATT write handler.',
            'Static registration and switch control flow are not a live observation of a pre-pair BLE write.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows),
                      'registered_callback': '0x0019ef38', 'event': '0x1401'}, ensure_ascii=False))


if __name__ == '__main__':
    main()
