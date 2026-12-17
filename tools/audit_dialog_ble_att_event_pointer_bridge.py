#!/usr/bin/env python3
"""Read-only pointer bridge from a lower BLE event to the ATT write gate."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1e3158: ('ldr', 'r4, [pc, #0x1f8]'),
    0x1e31a8: ('strb', 'r0, [r4, #0xc]'),
    0x1ec564: ('mov', 'r6, r1'),
    0x1ec568: ('ldr', 'r0, [r6, #0x10]'),
    0x1ec570: ('bl', '#0x1deef4'),
    0x1ec574: ('movs', 'r7, r0'),
    0x1ec5ac: ('ldr', 'r1, [r6, #0x10]'),
    0x1ec5b0: ('ldrb', 'r1, [r1, #0xc]'),
    0x1ec5b8: ('cmp', 'r1, #2'),
    0x1ec5cc: ('ldr', 'sl, [r6, #0x10]'),
    0x1deef4: ('ldrb', 'r2, [r0, #0xc]'),
    0x1deef8: ('ldr', 'r1, [pc, #-0x16c]'),
    0x1def10: ('cmp', 'r2, #2'),
    0x1def14: ('ldreq', 'r2, [pc, #0x194]'),
    0x1def18: ('addeq', 'r3, r1, r2'),
    0x1def1c: ('cmpeq', 'r3, r0'),
    0x1def24: ('movne', 'r0, #0'),
    0x1ec700: ('add', 'r6, r5, #0x88'),
    0x1ec768: ('b', '#0x1ecae8'),
    0x1ec8e0: ('ldrb', 'r1, [r7, #0x380]'),
    0x1ec8e4: ('cmp', 'r1, #2'),
    0x1ec8e8: ('bne', '#0x1ec93c'),
    0x1ec8ec: ('ldr', 'r3, [r6, #0x10]'),
    0x1ec8f8: ('bl', '#0x1ecb10'),
    0x1ec908: ('ldr', 'r1, [r6, #0x10]'),
    0x1ec90c: ('str', 'r1, [sp, #0x10]'),
    0x1ec910: ('add', 'r1, sp, #4'),
    0x1ec918: ('bl', '#0x1d5718'),
    0x1ec92c: ('addeq', 'r1, sp, #4'),
    0x1ec934: ('bleq', '#0x1da4c0'),
    0x1ecb3c: ('str', 'r3, [sp, #0xc]'),
    0x1d5720: ('mov', 'r6, r1'),
    0x1d5758: ('ldr', 'r1, [r6, #0xc]'),
    0x1d56e0: ('ldr', 'r0, [r6, #0x28]'),
    0x1d56e8: ('str', 'r0, [sp, #0xc]'),
    0x1d570c: ('bleq', '#0x1da4c0'),
    0x1da4d4: ('mov', 'r5, r1'),
    0x1dabac: ('strb', 'r1, [sl, #0x490]'),
    0x1dabb8: ('ldr', 'r2, [r5, #0xc]'),
    0x1dabc4: ('bl', '#0x1dcf60'),
    0x1dcf68: ('mov', 'r6, r2'),
    0x1dcfbc: ('ldrbne', 'r3, [r6, #0xc]'),
    0x1dcfc0: ('cmpne', 'r3, #2'),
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
        'connection_object': im.disasm(0x1e3158, 0x1e315c)[0]['literal'],
        'lookup_base': im.disasm(0x1deef8, 0x1deefc)[0]['literal'],
        'lookup_offset': im.disasm(0x1def14, 0x1def18)[0]['literal'],
        'forwarded_event_code': im.disasm(0x1ec8fc, 0x1ec900)[0]['literal'],
    }
    assert int(literals['connection_object']['u32'], 16) == 0xc14504c8
    assert int(literals['lookup_base']['u32'], 16) == 0xc144f21c
    assert int(literals['lookup_offset']['u32'], 16) == 0x12ac
    assert int(literals['forwarded_event_code']['u32'], 16) == 0x1121
    assert 0xc144f21c + 0x12ac == 0xc14504c8
    assert 4 + 0xc == 0x10  # forwarded event base is sp+4
    downstream_keys = list(im.read(0x839780, 0x11))
    assert downstream_keys[12] == 0x1f  # 0x1121 - 0x1102
    assert downstream_keys[8] == 0x10  # 0x1112 - 0x1102
    assert int.from_bytes(im.read(0x839764, 2), 'little') == 0
    assert int.from_bytes(im.read(0x83976c, 2), 'little') == 0x5cc
    assert 0x1da5bc + 0x5cc == 0x1dab88
    helper = im.disasm(0x1d5718, 0x1d5a40)
    assert not [r for r in helper if r['mnemonic'].startswith('str') and '[r6' in r['operands']]
    callers = im.branch_candidates([0x1da4c0, 0x1deef4])
    assert [r['vma'] for r in callers['0x001da4c0']] == ['0x001d570c', '0x001ec934']
    windows = {}
    for name, start, end in (
        ('canonical_connection_initializer', 0x1e3154, 0x1e31ac),
        ('lower_event_entry', 0x1ec558, 0x1ec5d8),
        ('type_and_pointer_lookup', 0x1deef4, 0x1def3c),
        ('disjoint_r6_reassignment', 0x1ec6f8, 0x1ec76c),
        ('forwarded_ble_event', 0x1ec8e0, 0x1ec93c),
        ('intervening_event_callback', 0x1ecb10, 0x1ecb50),
        ('event_helper_start', 0x1d5718, 0x1d57c0),
        ('first_event_sender', 0x1d5688, 0x1d5710),
        ('downstream_receiver_start', 0x1da4c0, 0x1da500),
        ('separate_att_write_dispatch', 0x1dab88, 0x1dabcc),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Conditional canonical type-2 pointer bridge through one lower BLE event to event 0x1121; not the 0x1112 ATT write branch',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'literals': literals,
        'direct_callers': callers,
        'helper_direct_stores_through_event_r6': [],
        'windows': windows,
        'derived_conditional_bridge': {
            'lower_event_connection_pointer': '[lower_event+0x10]',
            'type_2_accepted_pointer': '0xc14504c8',
            'forwarded_event_pointer': '[BLE_event_0x1121+0xc] = [lower_event+0x10] on the 0x1ec8e0 branch',
            'downstream_event_0x1121_handler': '0x001da5bc',
            'separate_event_0x1112_att_handler': '0x001dab88',
        },
        'limits': [
            'The branch at 0x1ec8e0 and the later 0x1da4c0 call are conditional.',
            'A type-1 object can use a different branch of 0x1deef4; a debug check at 0x1ec5b8 is not an execution guard.',
            'The intermediate 0x1ecb10 callback and 0x1d5718 callees may change object state; direct event+0xc stores were not seen in 0x1d5718.',
            'The other direct sender 0x1d5688 obtains event+0xc from input+0x28; its source is not established.',
            'The 0x1121 forwarded event does not select 0x1dab88/0x1dcf60; an earlier report wrongly conflated it with 0x1112.',
            'No actual ATT write, first-pair access or 0x14fe54(1) execution is observed.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows),
                      'canonical_type_2_pointer': '0xc14504c8'}, ensure_ascii=False))


if __name__ == '__main__':
    main()
