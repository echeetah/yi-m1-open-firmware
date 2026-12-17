#!/usr/bin/env python3
"""Read-only, address-bound check of the 0x400d0/1 GUI transform path."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x14df5c: ('mov', 'r5, r0'),
    0x14df6c: ('ldr', 'r0, [r5]'),
    0x14df7c: ('bl', '#0x14e510'),
    0x14dffc: ('blo', '#0x14e3a4'),
    0x14e514: ('strb', 'r1, [r2]'),
    0x14e3bc: ('str', 'r0, [sp, #0x34]'),
    0x14e424: ('bl', '#0x14df54'),
    0x14e428: ('ldr', 'r0, [pc, #0xbc]'),
    0x14e430: ('mov', 'r4, #0'),
    0x14e464: ('subs', 'r1, r1, #5'),
    0x14e46c: ('cmpne', 'r1, r0'),
    0x14e470: ('bne', '#0x14e47c'),
    0x14e47c: ('cmp', 'r4, #0'),
    0x14e480: ('bne', '#0x14e4b4'),
    0x14e488: ('bl', '#0x15de3c'),
    0x14e490: ('bl', '#0x14f47c'),
    0x14e498: ('bl', '#0x150064'),
    0x14e4a0: ('bl', '#0x150aa0'),
    0x14e4a8: ('bl', '#0x161ff4'),
    0x14e4b0: ('bl', '#0x14dd5c'),
    0x15de40: ('ldr', 'r0, [r0]'),
    0x15de48: ('subs', 'r0, r0, r1'),
    0x15de50: ('bl', '#0x370d28'),
    0x370d28: ('cmp', 'r0, #1'),
    0x370d2c: ('popne', '{r4, pc}'),
    0x14f480: ('mov', 'r4, r0'),
    0x14f488: ('ldr', 'r5, [r4]'),
    0x14f490: ('subs', 'r5, r5, r0'),
    0x14f494: ('bhs', '#0x14f4bc'),
    0x14f4bc: ('subs', 'r5, r5, #1'),
    0x14f4cc: ('subs', 'r5, r5, r0'),
    0x14f4d0: ('poplo', '{r0, r4, r5, r6, pc}'),
    0x150070: ('ldr', 'r2, [pc, #0x270]'),
    0x150074: ('subs', 'r1, r1, r2'),
    0x15007c: ('subs', 'r1, r1, #1'),
    0x150088: ('cmp', 'r1, r2'),
    0x15008c: ('bne', '#0x150818'),
    0x150818: ('add', 'sp, sp, #0xc4'),
    0x150aa4: ('mov', 'r4, r0'),
    0x150aa8: ('bl', '#0x1497ec'),
    0x150aac: ('bl', '#0x150bc0'),
    0x150ab0: ('popeq', '{r0, r1, r4, pc}'),
    0x150ab4: ('ldr', 'r1, [r4]'),
    0x150abc: ('subs', 'r1, r1, r0'),
    0x150ac4: ('bl', '#0x370504'),
    0x150ac8: ('bleq', '#0x14e7c4'),
    0x370504: ('cmp', 'r1, #1'),
    0x1623a8: ('mov', 'r5, r0'),
    0x161ffc: ('bl', '#0x1623a4'),
    0x162004: ('bl', '#0x14e770'),
    0x14e770: ('mov', 'r2, #8'),
    0x14e774: ('b', '#0x14e69c'),
    0x14e6a0: ('ldr', 'r0, [r1, r2]'),
    0x162010: ('ldr', 'r0, [r5]'),
    0x162028: ('bhi', '#0x162048'),
    0x162048: ('ldr', 'r1, [r5]'),
    0x16209c: ('moveq', 'r0, r5'),
    0x1620a0: ('bleq', '#0x161ee0'),
    0x1620a4: ('b', '#0x162260'),
    0x14dd68: ('bl', '#0x14dec8'),
    0x14dd6c: ('ldr', 'r4, [pc, #0x124]'),
    0x14dd70: ('cmp', 'r0, r1'),
    0x14dd74: ('bne', '#0x14dde8'),
    0x14dde8: ('bl', '#0x14dea4'),
    0x14ddec: ('bne', '#0x14de2c'),
    0x14dea4: ('ldr', 'r0, [r4]'),
    0x14dea8: ('cmp', 'r0, #0'),
    0x14deac: ('mov', 'pc, lr'),
    0x14ddf4: ('bl', '#0x149fd0'),
    0x14ddfc: ('ldr', 'r1, [r6, #0x440]'),
    0x14de04: ('blxne', 'r1'),
    0x14de20: ('add', 'r0, sp, #0x14'),
    0x14de24: ('bl', '#0x56980'),
    0x149fd4: ('ldr', 'r0, [r1, #0x184]'),
    0x14de14: ('mov', 'r6, #1'),
    0x14de28: ('str', 'r6, [r4]'),
    0x14dec8: ('mov', 'r5, r0'),
    0x14decc: ('ldr', 'r0, [r5]'),
    0x14de2c: ('ldr', 'r0, [r5]'),
    0x14de30: ('str', 'r0, [sp, #0x28]'),
    0x14de3c: ('ldr', 'r2, [r0, #0x78]'),
    0x14de40: ('add', 'r1, sp, #0x20'),
    0x14de44: ('blx', 'r2'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    literals = {hex(pc): im.disasm(pc, pc + 4)[0]['literal'] for pc in
                (0x14df78, 0x14dff4, 0x14e428, 0x14e468, 0x14dd6c, 0x14f484, 0x14f4c8, 0x150070,
                 0x150084, 0x150ab8, 0x162088, 0x162094)}
    assert literals['0x14df78']['u32'] == '0xc14ca480'
    assert literals['0x14dff4']['u32'] == '0x00060020'
    assert literals['0x14e428']['u32'] == '0x00010030'
    assert literals['0x14e468']['u32'] == '0x00010066'
    assert literals['0x14dd6c']['u32'] == '0xc1514a18'
    assert literals['0x14f484']['u32'] == '0x00010020'
    assert literals['0x14f4c8']['u32'] == '0x000f00cf'
    assert literals['0x150070']['u32'] == '0x00010020'
    assert literals['0x150084']['u32'] == '0x001f00e1'
    assert literals['0x150ab8']['u32'] == '0x00010090'
    assert literals['0x162088']['u32'] == '0x0001000f'
    assert literals['0x162094']['u32'] == '0x0007006f'
    routes = []
    for code in (0x400d0, 0x400d1):
        pre_60020 = (code - sum((0x10, 0x49, 9, 0xffbe, 0x40, 1,
                                 0xf, 1, 0x1f, 1, 0xf, 1, 0x1001f))) & 0xffffffff
        assert pre_60020 in (0x20010, 0x20011) and pre_60020 < 0x60020
        after_caller_filter = code - 0x10030 - sum((3, 0xd, 2, 0xe, 1, 3, 2, 5))
        assert after_caller_filter in (0x30075, 0x30076)
        assert after_caller_filter != 0x10066
        after_10020 = code - 0x10020
        after_10090 = code - 0x10090
        assert after_10020 in (0x300b0, 0x300b1)
        assert after_10090 in (0x30040, 0x30041)
        assert after_10020 - 1 < 0xf00cf
        assert after_10020 - 1 != 0x1f00e1
        assert after_10090 not in (0, 1)
        assert code - 0x5a > 2
        assert code - 0x10071 != 0x7006f
        routes.append({
            'input': f'0x{code:08x}',
            'transform_pre_0x60020': f'0x{pre_60020:08x}',
            'transform_exit': '0x14dffc blo 0x14e3a4',
            'caller_filter_remainder': f'0x{after_caller_filter:08x}',
            'caller_filter_exit': '0x14e470 bne 0x14e47c, r4 stays zero',
            'after_sub_0x10020': f'0x{after_10020:08x}',
            '15de3c': '0x370d28 cmp 1 -> popne, no pointer retained',
            '14f47c': '0x14f4d0 poplo after subtracting 1 and 0xf00cf',
            '150064': '0x15008c bne -> 0x150818 epilogue',
            'after_sub_0x10090': f'0x{after_10090:08x}',
            '150aa0': 'manager gate may exit; otherwise 0x370504 cmp 1 is NE',
            '161ff4': 'both global-gate outcomes reach default 0x1620a4 -> 0x162260',
        })
    result = {
        'scope': 'Synchronous post-transform handlers for saved GUI input 0x400d0/1',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'literals': literals, 'routes': routes,
        'constructor_fast_path': {
            'condition': '[c1514a18] != 0 at 0x14dea4 (runtime RAM, not present in trusted saved sections)',
            'path': '0x14dd74 bne 0x14dde8; 0x14ddec bne 0x14de2c; 0x14de30 copies [r5] to event +8',
            'zero_path_if_completed': '0x14de14 sets r6=1; 0x14de28 stores it to [c1514a18] before the same event-code copy',
            'saved_queue_callback_pointer': f'0x{im.u32(0xc09bbfd0):08x}',
            'caveat': 'Saved callback pointer is not a live RAM observation; its invocation and later screen callback remain conditional.'
        },
        'saved_screen_1d00': {
            'descriptor': '0xc09ccc58',
            'screen_id': f'0x{im.u32(0xc09ccc58):08x}',
            'gui_callback_plus_0x414': f'0x{im.u32(0xc09ccc58 + 0x414):08x}',
            'constructor_callback_plus_0x440': f'0x{im.u32(0xc09ccc58 + 0x440):08x}',
            'current_descriptor_saved_slot': f'0x{im.u32(0xc09bc0dc):08x}',
            'caveat': 'The saved +0x440 null pointer is relevant only if runtime current descriptor is 0xc09ccc58 and its field remains unchanged.'
        },
        'limitations': [
            'The arithmetic and shown A32 branches apply to the canonical saved image; the caller filter leads to the five handlers if the received code and local stack word remain unchanged.',
            'This proves no direct rewrite of the event code in these selected synchronous branches; it does not model asynchronous writes or arbitrary alias corruption.',
            'The 0x14dd5c constructor has a proven fast copy path only if its runtime word [c1514a18] is nonzero; the zero path has callbacks before the copy.',
            'The raw physical-button producer and live-camera state are not established.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; {len(routes)} selected input routes')


if __name__ == '__main__':
    main()
