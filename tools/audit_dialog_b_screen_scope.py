#!/usr/bin/env python3
"""Read-only screen-scope check for the conditional GUI code-2 B writer."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x149c20: ('ldr', 'r0, [r6, #0x184]'),
    0x149c24: ('ldr', 'r2, [r0, #0x414]'),
    0x149c28: ('mov', 'r1, r5'),
    0x149c2c: ('blx', 'r2'),
    0x145de4: ('str', 'lr, [sp, #-4]!'),
    0x145de8: ('ldr', 'r2, [r1, #8]'),
    0x145dec: ('ldr', 'r3, [pc, #0x5c0]'),
    0x145df0: ('cmp', 'r2, r3'),
    0x145df4: ('blne', '#0x1457d8'),
    0x1457f0: ('ldr', 'fp, [sl, #8]'),
    0x1457f8: ('sub', 'r0, fp, #1'),
    0x1457fc: ('cmp', 'r0, #0x3e'),
    0x145800: ('bhs', '#0x145810'),
    0x145808: ('bl', '#0x145320'),
    0x14532c: ('ldr', 'r0, [pc, #0x930]'),
    0x145330: ('ldr', 'r2, [r4, #8]'),
    0x145334: ('bl', '#0xb3714'),
    0x145368: ('mov', 'r0, r4'),
    0x14536c: ('bl', '#0x143690'),
    0x145a04: ('add', 'r0, sp, #0x80'),
    0x145a0c: ('bl', '#0x14b5a4'),
    0x145a10: ('subs', 'r0, r0, r6'),
    0x145a18: ('subs', 'r0, r0, #8'),
    0x145a1c: ('beq', '#0x145adc'),
    0x145b14: ('mov', 'r6, #1'),
    0x145b34: ('mov', 'r0, #0x1a00'),
    0x145b38: ('str', 'r0, [r5, #0x40]'),
    0x145b3c: ('strb', 'r6, [r5, #0x3d]'),
    0x145e1c: ('ldr', 'r4, [pc, #0x57c]'),
    0x145e4c: ('mov', 'r1, #0x2000'),
    0x145e54: ('str', 'r1, [r4, #0x40]'),
    0x14b5a8: ('ldr', 'r4, [pc, #0x16c]'),
    0x14b5cc: ('ldr', 'r0, [r4], #4'),
    0x14b5d0: ('ldr', 'r0, [r4, r0, lsl #2]'),
    0x1436d4: ('ldr', 'r0, [r1, #0x40]'),
    0x1436d8: ('cmp', 'r0, #0x1a00'),
    0x1436f8: ('bl', '#0x14bab0'),
}


def exact_pointers(image, value):
    out = {}
    for name, blob in image.blobs.items():
        locations = [BASES[name] + i * 4
                     for i, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4]))
                     if word == value]
        out[name] = [f'0x{x:08x}' for x in locations]
    return out


def main():
    target = Path(sys.argv[1])
    if target.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = image.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert image.disasm(0x145dec, 0x145df0)[0]['literal']['u32'] == '0x00020004'
    assert image.disasm(0x14532c, 0x145330)[0]['literal']['u32'] == '0x0061b970'
    assert image.disasm(0x145a08, 0x145a0c)[0]['literal']['u32'] == '0x000400d0'
    assert image.disasm(0x145e1c, 0x145e20)[0]['literal']['u32'] == '0xc1431ff8'
    assert image.disasm(0x14b5a8, 0x14b5ac)[0]['literal']['u32'] == '0xc142459c'

    registry = []
    for index in range(64):
        slot = 0x61bb10 + 4*index
        descriptor = image.u32(slot)
        if not descriptor:
            continue
        row = {'index': index, 'slot': f'0x{slot:08x}',
               'descriptor': f'0x{descriptor:08x}',
               'screen_id': f'0x{image.u32(descriptor):08x}',
               'input_callback_at_plus_0x414': f'0x{image.u32(descriptor+0x414):08x}'}
        registry.append(row)
    pair = next(row for row in registry if row['index'] == 25)
    other = next(row for row in registry if row['index'] == 32)
    assert pair == {'index': 25, 'slot': '0x0061bb74', 'descriptor': '0xc09ccc58',
                    'screen_id': '0x00001d00', 'input_callback_at_plus_0x414': '0x00186118'}
    assert other == {'index': 32, 'slot': '0x0061bb90', 'descriptor': '0xc09ba52c',
                     'screen_id': '0x00002000', 'input_callback_at_plus_0x414': '0x00145de4'}
    assert 0xc09ba52c + 0x414 == 0xc09ba940
    assert image.u32(0xc09ba940) == 0x145de4
    assert image.u32(0xc09ba52c+0x440) == 0x145e14

    branches = image.branch_candidates([0x145de4, 0x1457d8, 0x143690])
    assert [r['vma'] for r in branches['0x001457d8']] == ['0x00145df4']
    assert [r['vma'] for r in branches['0x00143690']] == ['0x0014536c']
    pointers = {f'0x{v:08x}': exact_pointers(image, v)
                for v in (0x145de4, 0x1457d8, 0x186118)}
    assert pointers['0x00145de4']['data'] == ['0xc09ba940']
    assert pointers['0x001457d8'] == {'text': [], 'rodata': [], 'data': []}
    assert pointers['0x00186118']['data'] == ['0xc09cd06c']

    result = {
        'scope': 'Static saved-image registry and direct A32 route only; current runtime descriptor, indirect aliases, event producer and transitions are not established.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'registry_rows': [pair, other],
        'registry_slots': [image.span(0x61bb74, 4), image.span(0x61bb90, 4)],
        'descriptors': [image.span(0xc09ccc58, 4), image.span(0xc09cd06c, 4),
                        image.span(0xc09ba52c, 4), image.span(0xc09ba940, 4),
                        image.span(0xc09ba96c, 4)],
        'direct_branches': branches,
        'aligned_exact_pointer_census': pointers,
        'windows': {
            'dispatch': image.disasm(0x149c18, 0x149c34),
            'screen_2000_wrapper': image.disasm(0x145de4, 0x145dfc),
            'small_event': image.disasm(0x1457d8, 0x145820),
            'code_2_case': image.disasm(0x145320, 0x145374),
            'state_1a00_route': image.disasm(0x145a04, 0x145a28)+image.disasm(0x145adc, 0x145b40),
            'gui_stack_pop': image.disasm(0x14b5a4, 0x14b5d8),
            'state_init': image.disasm(0x145e14, 0x145e60),
            'B_preconditions': image.disasm(0x1436c8, 0x1436fc),
        },
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; row 25 = 0x1d00/0x186118; row 32 = 0x2000/0x145de4')


if __name__ == '__main__':
    main()
