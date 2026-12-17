#!/usr/bin/env python3
"""Read-only evidence for the ...a7 descriptor/0x2305 conditional guard route."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

ROW = 0xc09c3828 + 6*0x1c
ANCHORS = {
    0x163c40: ('mov', 'r2, #0xc'),
    0x163c48: ('ldr', 'r3, [pc, #0x274]'),
    0x27a84: ('ldr', 'r1, [r6, #0x1c]'),
    0x27a8c: ('add', 'r1, r1, r0, lsl #2'),
    0x27a98: ('ldrsb', 'r2, [r1, #0x10]'),
    0x27ab8: ('bl', '#0x19b5b0'),
    0x19b63c: ('add', 'r0, r4, #1'),
    0x19b640: ('bl', '#0x18dbb0'),
    0x19b64c: ('ldr', 'r0, [r6, #0x1c]'),
    0x19b650: ('strb', 'r0, [r4, #0x11]'),
    0x1f2760: ('ldrb', 'r0, [r4, #0x11]'),
    0x1f2768: ('tst', 'r0, #0x30'),
    0x1f286c: ('strh', 'r6, [r4, #0x22]'),
    0x1f19ec: ('ldrh', 'r6, [r0, #0x22]'),
    0x1f19f0: ('cmp', 'r6, r2'),
    0x1f1a04: ('strne', 'r1, [r3]'),
    0x1f1fd8: ('bne', '#0x1f201c'),
    0x1f2054: ('ldrh', 'r0, [r5, #0x24]'),
    0x1f2058: ('cmp', 'r0, #2'),
    0x1f2068: ('bl', '#0x1f0918'),
    0x1f0918: ('ldrb', 'r1, [r0, #1]'),
    0x1f0920: ('orr', 'r0, r0, r1, lsl #8'),
    0x1f2070: ('ldrb', 'r0, [r7, #0x11]'),
    0x1f2078: ('tst', 'r0, #0x10'),
    0x1f2080: ('cmp', 'sl, #1'),
    0x1f2088: ('ldr', 'r1, [pc, #0x324]'),
    0x1f2090: ('strh', 'r1, [sp, #0x12]'),
    0x1f209c: ('moveq', 'sb, #1'),
    0x1f20a4: ('cmp', 'r0, sb'),
    0x1f20d4: ('str', 'sb, [r7, #0x28]'),
    0x1f2148: ('ldrb', 'r2, [r7]'),
    0x1f2154: ('add', 'r1, r7, #1'),
    0x1f2158: ('add', 'r0, r6, #1'),
    0x1f215c: ('bl', '#0x1b06cc'),
    0x1f2164: ('ldrh', 'r1, [sp, #0x12]'),
    0x1f2168: ('cmp', 'r1, r0'),
    0x1f2170: ('ldreq', 'r0, [r7, #0x28]'),
    0x1f2178: ('streq', 'r0, [r6, #0x20]'),
    0x1f2198: ('strh', 'r1, [r0]'),
    0x1f2294: ('bl', '#0x19f718'),
    0x19b910: ('ldr', 'r0, [r0, #0x20]'),
    0x19b918: ('str', 'r0, [r1, #0x10]'),
    0x30ab50: ('ldr', 'r0, [r4, #0x10]'),
    0x30ab54: ('cmp', 'r0, #0'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x163c48, 0x163c4c)[0]['literal']['u32'] == '0xc09c3828'
    assert im.disasm(0x1f2088, 0x1f208c)[0]['literal']['u32'] == '0x00002305'
    row = im.span(ROW, 28)
    assert row['bytes_hex'] == '4946deb6385084a87b47ad25a76d104110000000100000001f000000'
    assert im.read(ROW+0x14,4) == b'\x10\x00\x00\x00'
    result = {
        'scope': 'Conditional saved-code registration and descriptor-handle branch for ...a7. No external ATT or live-state proof.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'a7_row': row,
        'anchors': anchors,
        'windows': {
            'table_registration': im.disasm(0x163c38,0x163c58) + im.disasm(0x27a84,0x27abc) + im.disasm(0x19b624,0x19b66c),
            'descriptor_handle_registration': im.disasm(0x1f275c,0x1f277c) + im.disasm(0x1f2850,0x1f2878),
            'descriptor_handle_lookup': im.disasm(0x1f19d8,0x1f1a0c),
            'notify_state_event': im.disasm(0x1f2050,0x1f20a8) + im.disasm(0x1f20a8,0x1f20dc) + im.disasm(0x1f2148,0x1f21a8),
            'event_payload_to_nonzero_guard': im.disasm(0x19b8f0,0x19b924) + im.disasm(0x30ab50,0x30ab5c),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; ...a7 property 0x10; descriptor handle and enable-state branch')


if __name__ == '__main__':
    main()
