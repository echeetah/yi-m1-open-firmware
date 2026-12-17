#!/usr/bin/env python3
"""Byte proof of the static 0x200102 GUI producer and subtype-5 packet."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x279e0: ('mov', 'r0, #5'),
    0x279e4: ('str', 'r0, [sp, #0x2c]'),
    0x27a08: ('add', 'r1, sp, #0x2c'),
    0x27a0c: ('bl', '#0x28410'),
    0x27a58: ('ldr', 'r2, [pc, #0x6fc]'),
    0x27a5c: ('ldr', 'r3, [pc, #0x6fc]'),
    0x27a64: ('stm', 'r0, {r1, r2, r3}'),
    0x27a70: ('bl', '#0x19b52c'),
    0x19b584: ('ldr', 'r1, [r7, #0x1c]'),
    0x19b588: ('str', 'r1, [r6, #8]'),
    0x19b58c: ('ldr', 'r1, [r7, #0x20]'),
    0x19b590: ('str', 'r1, [r6, #4]'),
    0x19b2a0: ('ldr', 'r4, [pc, #0x6f0]'),
    0x19b2b4: ('ldr', 'ip, [ip, #4]'),
    0x19b2c8: ('blx', 'ip'),
    0x19b854: ('ldr', 'r4, [pc, #0x180]'),
    0x19b888: ('ldr', 'r1, [r4]'),
    0x19b898: ('blxne', 'r1'),
    0x19bc8c: ('ldreq', 'r1, [pc, #-0x30]'),
    0x28414: ('ldr', 'r0, [pc, #-0x2c8]'),
    0x28418: ('mov', 'r2, #0x28'),
    0x2841c: ('bl', '#0x2547c'),
    0x3fefdc: ('mov', 'r4, r0'),
    0x254a0: ('str', 'r4, [sp]'),
    0x254c4: ('ldr', 'r2, [pc, #0x6dc]'),
    0x254d0: ('bl', '#0x126d88'),
    0x252b0: ('ldr', 'r2, [pc, #0x8f0]'),
    0x252bc: ('bl', '#0x126e08'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x14e424: ('bl', '#0x14df54'),
    0x14e430: ('mov', 'r4, #0'),
    0x14e470: ('bne', '#0x14e47c'),
    0x14e488: ('bl', '#0x15de3c'),
    0x14e490: ('bl', '#0x14f47c'),
    0x14e498: ('bl', '#0x150064'),
    0x14df6c: ('ldr', 'r0, [r5]'),
    0x14dff8: ('subs', 'r1, r1, r0'),
    0x14dffc: ('blo', '#0x14e3a4'),
    0x14e03c: ('ldr', 'r0, [pc, #0x494]'),
    0x14e040: ('subs', 'r1, r1, r0'),
    0x14e04c: ('bne', '#0x14e3a4'),
    0x14e3a8: ('pop', '{r4, r5, pc}'),
    0x15de48: ('subs', 'r0, r0, r1'),
    0x15de50: ('bl', '#0x370d28'),
    0x370d28: ('cmp', 'r0, #1'),
    0x370d2c: ('popne', '{r4, pc}'),
    0x14f494: ('bhs', '#0x14f4bc'),
    0x14f4cc: ('subs', 'r5, r5, r0'),
    0x14f4d0: ('poplo', '{r0, r4, r5, r6, pc}'),
    0x14f4e0: ('pophi', '{r0, r4, r5, r6, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    checked = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    assert im.u32(0x28154) == 0x200102
    assert im.u32(0x2815c) == 0x2784c
    assert im.u32(0x28160) == 0x278d0
    assert im.u32(0x83586c) == 0x2304
    assert im.u32(0x835870) == 0x19b84c
    bt_source = 'C:/XC_ODM/sdk/SDK_selfcheck/src/EV9x_DevEnv/btstack/bluesdk/minios/me_app/aic_if.c'
    assert im.string(0x8358d3) == bt_source
    assert im.disasm(0x19bc8c, 0x19bc90)[0]['literal']['u32'] == '0x008358d3'
    assert im.disasm(0x19b854, 0x19b858)[0]['literal']['u32'] == '0xc1558374'
    assert im.disasm(0x254c4, 0x254c8)[0]['literal']['u32'] == '0xc14e1248'
    assert im.disasm(0x252b0, 0x252b4)[0]['literal']['u32'] == '0xc14e1248'
    callers = im.branch_candidates((0x28410, 0x2547c, 0x14e3ac))
    assert [r['vma'] for r in callers['0x00028410']] == [
        '0x000278c4', '0x00027a0c', '0x00027efc', '0x00027ffc']
    # 0x14df54 select chain for 0x200102, using literal arithmetic only.
    x = 0x200102
    initial_subtractors = (0x10, 0x49, 9, 0xffbe, 0x40, 1, 0xf, 1,
                           0x1f, 1, 0xf, 1, 0x1001f, 0x60020)
    for n in initial_subtractors:
        x = (x - n) & 0xffffffff
    assert x == 0x180022  # blo at 0x14dffc is false.
    for n in (2, 2, 1, 8, 2):
        x = (x - n) & 0xffffffff
    assert x == 0x180013
    assert im.disasm(0x14e03c, 0x14e040)[0]['literal']['u32'] == '0x00780d21'
    x = (x - 0x780d21) & 0xffffffff
    assert x != 0 and x != 1  # bne at 0x14e04c returns unchanged.
    assert 0x200102 - 0x10020 == 0x1f00e2 != 1
    assert (0x1f00e2 - 1 - 0xf00cf) == 0x100012 > 2
    result = {
        'scope': 'Static producer 0x28410, subtype-5 packet, queue handoff, and first GUI transformer for code 0x200102; callbacks/transport/runtime gates unresolved',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'literals': [im.span(a, 4) | {'u32': f'0x{im.u32(a):08x}'}
                     for a in (0x28154, 0x2815c, 0x28160, 0x83586c, 0x835870)],
        'direct_callers': callers,
        'module_path': {'span': im.span(0x8358d3, len(bt_source) + 1),
                        'string': bt_source,
                        'xref': im.disasm(0x19bc8c, 0x19bc90)[0]},
        'transform_arithmetic': {'code': '0x00200102',
                                 'r1_before_0x14dffc': '0x00180022',
                                 'r1_before_0x14e03c': '0x00180013',
                                 'r1_after_0x14e040': f'0x{x:08x}',
                                 'result': '0x14e04c bne to return; 0x15de3c and 0x14f47c also return before mutating this event word'},
        'windows': {
            'subtype5': im.disasm(0x279c8, 0x27a10),
            'registration': im.disasm(0x27a38, 0x27a78),
            'callback_registry_write': im.disasm(0x19b52c, 0x19b5ac),
            'event_dispatch': im.disasm(0x19b290, 0x19b2d0),
            'module_path_xref': im.disasm(0x19bc80, 0x19bca8),
            'callback_registry_read': im.disasm(0x19b84c, 0x19b89c),
            'producer': im.disasm(0x28410, 0x28424),
            'queue_sender': im.disasm(0x2547c, 0x254e8),
            'queue_receiver': im.disasm(0x252b0, 0x25334),
            'first_transform': im.disasm(0x14df54, 0x14e050),
            'second_filter': im.disasm(0x14e428, 0x14e49c),
            'first_two_interceptors': (im.disasm(0x15de3c, 0x15de58)
                                       + im.disasm(0x14f47c, 0x14f4e4)),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} anchors and literal/branch controls')


if __name__ == '__main__':
    main()
