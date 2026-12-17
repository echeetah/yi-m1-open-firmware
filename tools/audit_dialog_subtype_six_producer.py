#!/usr/bin/env python3
"""Bounded direct-producer check for GUI subtype 6 and GATT event 0x2305."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

ANCHORS = {
    0x19b2a0: ('ldr', 'r4, [pc, #0x6f0]'),
    0x19b2a8: ('ldrh', 'r4, [ip, r4]!'),
    0x19b2b4: ('ldr', 'ip, [ip, #4]'),
    0x19b2c8: ('blx', 'ip'),
    0x19b8f0: ('mov', 'r2, r1'),
    0x19b8f4: ('ldr', 'r1, [pc, #0xe4]'),
    0x19b918: ('str', 'r0, [r1, #0x10]'),
    0x19b91c: ('mov', 'r0, #0x1f'),
    0x19b920: ('b', '#0x19a014'),
    0x28414: ('ldr', 'r0, [pc, #-0x2c8]'),
    0x28418: ('mov', 'r2, #0x28'),
    0x2841c: ('bl', '#0x2547c'),
    0x278ac: ('mov', 'r1, #4'),
    0x278b0: ('str', 'r1, [sp, #0x2c]'),
    0x278c4: ('bl', '#0x28410'),
    0x279e0: ('mov', 'r0, #5'),
    0x279e4: ('str', 'r0, [sp, #0x2c]'),
    0x27a0c: ('bl', '#0x28410'),
    0x27e80: ('mov', 'r0, #6'),
    0x27e84: ('b', '#0x27ef0'),
    0x27eec: ('mov', 'r0, #7'),
    0x27ef8: ('str', 'r0, [sp, #0x2c]'),
    0x27efc: ('bl', '#0x28410'),
    0x27fec: ('mov', 'r0, #0xa'),
    0x27ff8: ('str', 'r0, [sp, #0x2c]'),
    0x27ffc: ('bl', '#0x28410'),
    0x150104: ('bl', '#0xe948'),
    0x150114: ('bl', '#0x3bfe18'),
    0x150118: ('add', 'pc, pc, r1, lsl #2'),
    0x1507b0: ('mov', 'r0, #6'),
    0x1507b4: ('bl', '#0x150838'),
    0x1507c8: ('streq', 'r0, [r1, #0x24]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x19b2a0, 0x19b2a4)[0]['literal']['u32'] == '0x00835824'
    assert im.disasm(0x28414, 0x28418)[0]['literal']['u32'] == '0x00200102'
    callback_rows = []
    for i in range(11):
        a = 0x835824 + 12 * i
        b = im.read(a, 12)
        event_id, pad, cb, tail = struct.unpack('<HHII', b)
        callback_rows.append(dict(index=i, event_id=f'0x{event_id:04x}',
                                  callback=f'0x{cb:08x}', raw=im.span(a, 12)))
    assert [(x['event_id'], x['callback']) for x in callback_rows[6:10]] == [
        ('0x2304', '0x0019b84c'), ('0x2305', '0x0019b8f0'),
        ('0x2306', '0x0019b924'), ('0x2307', '0x0019b944')]
    calls = im.branch_candidates([0x28410])['0x00028410']
    assert [x['vma'] for x in calls] == [
        '0x000278c4', '0x00027a0c', '0x00027efc', '0x00027ffc']
    exact_code = []
    for name, blob in im.blobs.items():
        for i, (v,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
            if v == 0x200102:
                exact_code.append(im.span(BASES[name] + i*4, 4))
    assert len([x for x in exact_code if x['section'] == 'text']) == 1
    assert len([x for x in exact_code if x['section'] == 'rodata']) == 8
    result = {
        'scope': 'Direct ARM branches to 0x28410 plus alternate predecessor 0x27e80 and saved 0x2305 dispatch row; not a full producer or runtime census.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'event_callback_rows': callback_rows,
        'direct_callers_to_0x28410': calls,
        'subtypes_at_direct_callers': [4, 5, [6, 7], 10],
        'exact_aligned_0x200102_words': exact_code,
        'windows': {
            '0x2305_callback': im.disasm(0x19b8f0, 0x19b924),
            '0x28410_producer': im.disasm(0x28410, 0x28424),
            'four_direct_callers': [im.disasm(a-24, a+4) for a in (0x278c4, 0x27a0c, 0x27efc, 0x27ffc)],
            'alternate_subtype_six_predecessor': im.disasm(0x27e3c, 0x27e88) + im.disasm(0x27ee8, 0x27f00),
            'subtype6_consumer': im.disasm(0x1500fc, 0x150120) + im.disasm(0x1507b0, 0x1507d0),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} anchors; 11 event rows; 4 direct producer call-sites; 0x27efc admits subtype 6 or 7')


if __name__ == '__main__':
    main()
