#!/usr/bin/env python3
"""Read-only proof of a conditional cb47 -> cb45 -> raw-word 1-to-0 route."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xda424: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0xda430: ('bl', '#0xcf884'),
    0xda438: ('cmp', 'r0, #0xe7'),
    0xda43c: ('beq', '#0xda4ec'),
    0xda4a4: ('ldr', 'r0, [pc, #0x890]'),
    0xda4a8: ('mov', 'r1, #0x1f'),
    0xda4ac: ('bl', '#0x38fc0'),
    0xda4f0: ('ldr', 'r0, [pc, #0x844]'),
    0xda4f4: ('mov', 'r1, #0x1f'),
    0xda4f8: ('bl', '#0xd87f4'),
    0xda4fc: ('beq', '#0xda7c0'),
    0xd87f8: ('ldr', 'r6, [pc, #0xd2c]'),
    0xd8800: ('subs', 'r0, r7, r6'),
    0xda500: ('subs', 'r0, r0, #5'),
    0xda508: ('bl', '#0xc5d34'),
    0xda510: ('subs', 'r0, r0, #0xf9'),
    0xda518: ('bl', '#0xc5d08'),
    0xda520: ('subs', 'r0, r0, #4'),
    0xda528: ('subs', 'r0, r0, #2'),
    0xda530: ('bl', '#0x18010'),
    0xda538: ('subs', 'r0, r0, #2'),
    0xda53c: ('ldrne', 'r1, [pc, #0x7fc]'),
    0xda540: ('subsne', 'r0, r0, r1'),
    0xda548: ('subs', 'r0, r0, #0x13'),
    0xda54c: ('subs', 'r0, r0, #1'),
    0xda558: ('subs', 'r0, r0, #3'),
    0xda55c: ('blo', '#0xda5a0'),
    0xc5d38: ('ldr', 'r1, [pc, #-0xcc0]'),
    0xc5d3c: ('bl', '#0xd0234'),
    0xd0234: ('subs', 'r0, r0, r1'),
    0xd0238: ('subs', 'r0, r0, #1'),
    0xc5d08: ('ldr', 'r1, [pc, #-0xc8c]'),
    0xc5d0c: ('subs', 'r0, r0, r1'),
    0x18010: ('subs', 'r0, r0, #3'),
    0x18014: ('subs', 'r0, r0, #1'),
    0xda5a4: ('ldr', 'r0, [pc, #0x798]'),
    0xda5a8: ('cmp', 'r0, r7'),
    0xda5ac: ('ldrne', 'r0, [pc, #0x794]'),
    0xda5b0: ('ldreq', 'r0, [pc, #0x794]'),
    0xda5b4: ('bl', '#0x3ceb0'),
    0x3ceb0: ('mov', 'r1, r0'),
    0x3ceb4: ('mov', 'r0, #1'),
    0x3ceb8: ('b', '#0x3cda4'),
    0x3cda8: ('ldr', 'ip, [pc, #0x37c]'),
    0x3cdac: ('ldr', 'r2, [ip]'),
    0x3cdb4: ('ldr', 'r5, [pc, #0x400]'),
    0x3cdb8: ('ldr', 'r3, [pc, #0x368]'),
    0x3cdbc: ('cmp', 'r1, r5'),
    0x3cdc0: ('bne', '#0x3ce18'),
    0x3cdc4: ('ldr', 'r3, [r3]'),
    0x3cdc8: ('sub', 'r2, r2, #1'),
    0x3cdd0: ('str', 'r2, [ip]'),
    0x3cdd4: ('tst', 'r5, #2'),
    0x3cdd8: ('beq', '#0x3ce0c'),
    0x3ce0c: ('cmp', 'r2, #0'),
    0x3ce10: ('bge', '#0x3ce84'),
    0x3ce84: ('bl', '#0x40928'),
    0x3ce88: ('cmp', 'r0, #1'),
    0x3ce8c: ('bne', '#0x3cea4'),
    0x3ce90: ('ldr', 'r5, [r3, #0xc]'),
    0x3ce94: ('cmp', 'r5, #0'),
    0x3ce98: ('ldrbne', 'r3, [r5, r2]'),
    0x3ce9c: ('tstne', 'r3, #1'),
    0x3cea0: ('bne', '#0x3cdb4'),
    0x3cea4: ('subs', 'r0, r4, r2'),
    0x3cea8: ('movne', 'r0, #1'),
    0x3ceac: ('pop', '{r4, r5, r6, pc}'),
    0x40928: ('ldr', 'r6, [r3, #8]'),
    0x4092c: ('rsb', 'r5, r2, r2, lsl #2'),
    0x40930: ('add', 'r5, r6, r5, lsl #2'),
    0x40934: ('str', 'r5, [r3, #0x10]'),
    0x40938: ('mov', 'pc, lr'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (pc, row, expected)
        rows.append(row)
    literals = {}
    for pc, value in {0xda4a4: 0xda424, 0xd87f8: 0xc00a, 0xc5d38: 0x2ff,
                      0xc5d08: 0x5f8, 0xda53c: 0x126,
                      0xda5a4: 0xcb47, 0xda5ac: 0xcb46,
                      0xda5b0: 0xcb45, 0x3cda8: 0xc140e97c,
                      0x3cdb4: 0xcb45, 0x3cdb8: 0xc140e980}.items():
        actual = image.disasm(pc, pc + 4)[0]['literal']['u32']
        assert actual == f'0x{value:08x}', (pc, actual, value)
        literals[f'0x{pc:08x}'] = actual
    calls = image.branch_candidates({0xda424, 0x3ceb0, 0x3cda4})
    assert len(calls['0x000da424']) == 0
    assert any(x['vma'] == '0x000da5b4' for x in calls['0x0003ceb0'])
    assert any(x['vma'] == '0x0003ceb8' for x in calls['0x0003cda4'])
    rodata_refs = [0x43f800 + 4 * i for i, (word,) in
                   enumerate(struct.iter_unpack('<I', image.blobs['rodata']))
                   if word == 0xda424]
    assert len(rodata_refs) == 40
    descriptor = {
        'flags': image.u32(0xc09b25a8),
        'flag_bytes_pointer': image.u32(0xc09b25a8 + 0xc),
        'count': image.u32(0xc09b25a8 + 0x18),
    }
    assert descriptor == {'flags': 0x10002010,
                          'flag_bytes_pointer': 0xc150b533,
                          'count': 1}
    assert descriptor['flags'] & 2 == 0
    steps = [0xc00a, 5, 0x2ff, 1, 0xf9, 0x5f8, 4, 2,
             3, 1, 2, 0x126, 0x13, 1]
    r = 0xcb47
    values = [r]
    for amount in steps:
        r -= amount
        values.append(r)
    assert values == [0xcb47, 0xb3d, 0xb38, 0x839, 0x838, 0x73f,
                      0x147, 0x143, 0x141, 0x13e, 0x13d, 0x13b,
                      0x15, 2, 1]
    assert r < 3 and (r - 3) < 0
    result = {
        'scope': 'Conditional route for incoming r7=cb47 and mode e7; not an observed event',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literals': literals,
        'direct_branch_candidates': calls,
        'aligned_rodata_pointers_to_da424': [f'0x{x:08x}' for x in rodata_refs],
        'saved_descriptor_c09b25a8': {k: f'0x{v:08x}' for k, v in descriptor.items()},
        'dispatcher_subtractions': steps,
        'values_for_incoming_r7_cb47': values,
        'conditional_effect': 'If mode e7 and incoming r7=cb47 pass the local guards, 0xda5b0 supplies cb45 to 0x3ceb0; 0x3cda4 then stores old c140e97c-1, yielding 0 if old word was 1.',
        'local_return_witness': 'If c140e980 points to saved c09b25a8 and runtime byte [c150b533]&1=0, the flags bit2 is clear; after storing word 0, 0x3ce0c/0x3ce84/0x3cea4 return status 1 without another direct word store.',
        'limitations': [
            'Incoming r7=cb47 and registration/delivery of 0xda424 are not observed or tied to a physical button.',
            'The route includes nested helpers and further actions after the word store; preservation of c140e8e6 and c14c7b20 is not proved.',
            'No temporal order with the cb49 writer or ff01 index decrement is established.',
            'No raw-to-GUI bridge or pairing result is established.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; conditional cb47-to-word0 route')


if __name__ == '__main__':
    main()
