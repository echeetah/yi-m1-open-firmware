#!/usr/bin/env python3
"""Read-only byte audit of the 0x1d00 entry routes and exact code pointers."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x14e498: ('bl', '#0x150064'),
    0x15006c: ('ldr', 'r1, [r0]'),
    0x150078: ('beq', '#0x150094'),
    0x15008c: ('bne', '#0x150818'),
    0x1500fc: ('ldr', 'r5, [r0, #4]'),
    0x150104: ('bl', '#0xe948'),
    0x150114: ('bl', '#0x3bfe18'),
    0x150118: ('add', 'pc, pc, r1, lsl #2'),
    0x3bfe18: ('lsl', 'r0, r0, #1'),
    0x3bfe1c: ('ldrh', 'r1, [r1, r0]'),
    0x150224: ('bl', '#0x14fad8'),
    0x14fb18: ('bl', '#0x1917d0'),
    0x14fb74: ('subs', 'r1, r4, #1'),
    0x14fb7c: ('bhi', '#0x14fde0'),
    0x14fb84: ('ldrb', 'r0, [r0, r1]'),
    0x14fb88: ('add', 'pc, pc, r0, lsl #2'),
    0x14fbcc: ('bl', '#0x14f938'),
    0x14f9b8: ('mov', 'r5, #1'),
    0x14f9bc: ('str', 'r5, [r4, #0x4d8]'),
    0x14f9c0: ('mov', 'r0, r5'),
    0x14f9c4: ('bl', '#0x1862fc'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x186338: ('ldr', 'r0, [pc, #-0xc4]'),
    0x18633c: ('str', 'r6, [r0]'),
    0x186344: ('mov', 'r1, #0x1d00'),
    0x186348: ('bl', '#0x1492fc'),
    0x185f64: ('str', 'r5, [r4, #0x184]'),
}

TARGETS = (0x14e3ac, 0x1499bc, 0x186118, 0x149c20,
           0x32364c, 0x3224d0, 0x253b4, 0x185be8,
           0x14de4c, 0x1862fc)


def exact_pointer_census(im):
    result = {f'0x{t:08x}': [] for t in TARGETS}
    for section in ('rodata', 'data'):
        blob = im.blobs[section]
        for off in range(0, len(blob) - 3, 4):
            value = struct.unpack_from('<I', blob, off)[0]
            key = f'0x{value:08x}'
            if key in result:
                result[key].append(im.span(BASES[section] + off, 4))
    return result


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
    # The GUI interceptor's one-word filter: 0x200102 - 0x10020 - 1 = 0x1f00e1.
    assert im.u32(0x1502e8) == 0x10020
    assert im.u32(0x1502ec) == 0x1f00e1
    assert 0x10020 + 1 + 0x1f00e1 == 0x200102
    outer_table = struct.unpack('<8H', im.read(0x15011c, 16))
    outer_destinations = [0x150120 + 4 * value for value in outer_table]
    assert outer_destinations[5] == 0x15019c
    # Switch index 3 (parsed r4 == 4) lands at the sole 0x14f938 caller.
    table = im.read(0x14fb8c, 10)
    destinations = [0x14fb90 + 4 * byte for byte in table]
    assert destinations[3] == 0x14fbc8
    assert im.disasm(destinations[3], destinations[3] + 8)[1]['operands'] == '#0x14f938'
    branches = im.branch_candidates((0x14fad8, 0x14f938, 0x1862fc))
    assert [r['vma'] for r in branches['0x0014fad8']] == ['0x00150224']
    assert [r['vma'] for r in branches['0x0014f938']] == ['0x0014fbcc']
    assert '0x0014f9c4' in [r['vma'] for r in branches['0x001862fc']]
    pointers = exact_pointer_census(im)
    assert [r['vma'] for r in pointers['0x001499bc']] == ['0xc09bbfd0']
    assert [r['vma'] for r in pointers['0x00186118']] == ['0xc09cd06c']
    assert [r['vma'] for r in pointers['0x00185be8']] == ['0xc09cd074']
    result = {
        'scope': 'Verified entry route and exact aligned pointers in rodata/data; no firmware execution or full indirect call graph',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': checked,
        'windows': {
            'gui_filter': im.disasm(0x150064, 0x150100),
            'outer_case': im.disasm(0x150100, 0x150240),
            'inner_case': im.disasm(0x14fad8, 0x14fbd4),
            'pair_entry': im.disasm(0x14f938, 0x14f9d0),
            'dialog_selector': im.disasm(0x1862fc, 0x186354),
        },
        'filter_literals': [im.span(a, 4) | {'u32': f'0x{im.u32(a):08x}'}
                            for a in (0x1502e8, 0x1502ec)],
        'gui_filter_code': '0x00200102',
        'outer_jump_table': {'span': im.span(0x15011c, 16),
                             'subtype_0_to_7_destinations': [f'0x{x:08x}' for x in outer_destinations]},
        'jump_table': {'span': im.span(0x14fb8c, 10),
                       'r4_1_to_10_destinations': [f'0x{x:08x}' for x in destinations]},
        'direct_branch_candidates': branches,
        'exact_aligned_pointers_rodata_data': pointers,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(checked)} anchors and {len(TARGETS)} exact-pointer targets')


if __name__ == '__main__':
    main()
