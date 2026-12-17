#!/usr/bin/env python3
"""Read-only, byte-anchored trace of raw 0xc30e/f to internal event 0x10071."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1d350: ('mov', 'r0, r6'),
    0x1d354: ('bl', '#0x2ac60'),
    0x1d358: ('cmp', 'r6, r7'),
    0x1d35c: ('beq', '#0x1d36c'),
    0x1d360: ('bl', '#0x2a2e8'),
    0x1d368: ('bne', '#0x1d384'),
    0x1d374: ('ldr', 'r0, [pc, #0xb04]'),
    0x1d378: ('mov', 'r2, #4'),
    0x1d37c: ('bl', '#0x2547c'),
    0x25484: ('mov', 'r6, r2'),
    0x2548c: ('bl', '#0x3fefdc'),
    0x254a0: ('str', 'r4, [sp]'),
    0x254a8: ('add', 'r0, r4, #4'),
    0x254ac: ('bl', '#0x18dbb0'),
    0x254b0: ('bl', '#0x28ddc'),
    0x254b4: ('beq', '#0x254dc'),
    0x254c4: ('ldr', 'r2, [pc, #0x6dc]'),
    0x254c8: ('mov', 'r1, r4'),
    0x254cc: ('bl', '#0x2670c'),
    0x254d0: ('bl', '#0x126d88'),
    0x3fefdc: ('mov', 'r4, r0'),
    0x3fefe0: ('mov', 'r5, r1'),
    0x326e48: ('mov', 'r2, r6'),
    0x326e4c: ('mov', 'r1, r5'),
    0x2670c: ('ldr', 'r0, [r2]'),
    0x26710: ('mov', 'r2, #0x98'),
    0x126dc0: ('add', 'r0, r7, #8'),
    0x126dc4: ('bl', '#0x18dbb0'),
    0x252b0: ('ldr', 'r2, [pc, #0x8f0]'),
    0x252b8: ('bl', '#0x2670c'),
    0x252bc: ('bl', '#0x126e08'),
    0x126e74: ('add', 'r1, r0, #8'),
    0x126e7c: ('bl', '#0x18dbb0'),
    0x252c0: ('cmp', 'r0, #0'),
    0x252c4: ('bne', '#0x25334'),
    0x252e0: ('ldr', 'r0, [sp, #0x10]'),
    0x252e8: ('cmp', 'r0, r1'),
    0x252ec: ('bne', '#0x25304'),
    0x25304: ('str', 'r0, [sp, #8]'),
    0x25310: ('tst', 'r0, #0x10000'),
    0x25314: ('ldrne', 'r1, [pc, #0x8a0]'),
    0x25318: ('andne', 'r0, r0, #0xff'),
    0x2531c: ('ldrbne', 'r0, [r1, r0]'),
    0x25320: ('cmpne', 'r0, #0'),
    0x25324: ('addeq', 'r0, sp, #8'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x192c58: ('mov', 'r4, r0'),
    0x192c5c: ('ldr', 'r0, [r4]'),
    0x14e3b4: ('bl', '#0x192c58'),
    0x14e3bc: ('str', 'r0, [sp, #0x34]'),
    0x14e424: ('bl', '#0x14df54'),
    0x14df6c: ('ldr', 'r0, [r5]'),
    0x14df7c: ('bl', '#0x14e510'),
    0x14e514: ('strb', 'r1, [r2]'),
    0x14dfc0: ('subs', 'r1, r1, #1'),
    0x14dfc4: ('beq', '#0x14e208'),
    0x14e210: ('bl', '#0x14e808'),
    0x14e21c: ('bl', '#0x150b84'),
    0x14e220: ('beq', '#0x14e3a4'),
    0x14e230: ('mov', 'r0, #1'),
    0x14e234: ('bl', '#0x14e7c4'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        ins = im.disasm(address, address + 4)[0]
        assert (ins['mnemonic'], ins['operands']) == expected, ins
        anchors.append(ins)
    assert im.disasm(0x1d374, 0x1d378)[0]['literal']['u32'] == '0x00010071'
    assert im.disasm(0x254c4, 0x254c8)[0]['literal']['u32'] == '0xc14e1248'
    assert im.disasm(0x252b0, 0x252b4)[0]['literal']['u32'] == '0xc14e1248'
    assert im.disasm(0x252e4, 0x252e8)[0]['literal']['u32'] == '0x80000f00'
    assert im.disasm(0x25314, 0x25318)[0]['literal']['u32'] == '0xc14c7df2'
    assert 0x10071 != 0x80000f00 and 0x10071 & 0x10000
    assert 0x10071 & 0xff == 0x71
    assert 0x10 + 0x49 + 9 + 0xffbe + 0x40 + 1 + 0xf + 1 == 0x10071
    result = {
        'scope': 'Conditional raw-code producer to event 0x10071 consumer through same GUI queue; no physical-button mapping or runtime delivery claim',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'producer_literal': im.span(0x1de80, 4),
        'sender_queue_literal': im.span(0x25ba8, 4),
        'receiver_queue_literal': im.span(0x25ba8, 4),
        'delivery_gate_byte_address': '0xc14c7e63',
        'windows': {
            'raw_producer': im.disasm(0x1d350, 0x1d384),
            'message_constructor': im.disasm(0x2547c, 0x254dc),
            'queue_send': im.disasm(0x126d88, 0x126dd0),
            'queue_receive': im.disasm(0x126e08, 0x126e80),
            'event_receiver': im.disasm(0x252a4, 0x2532c),
            'event_dispatch': im.disasm(0x14e3ac, 0x14e4b4),
            'consumer_selection': im.disasm(0x14df54, 0x14dfcc),
            'consumer_effect': im.disasm(0x14e208, 0x14e23c),
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(anchors)} A32 anchors and shared queue identity')


if __name__ == '__main__':
    main()
