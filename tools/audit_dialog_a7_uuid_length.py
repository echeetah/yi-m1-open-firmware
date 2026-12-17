#!/usr/bin/env python3
"""Byte-check the conditional 16-byte ...a7 UUID transfer to GUI_packet+8."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

BASE = 0xc09c3828
ROW = BASE + 6*0x1c
ANCHORS = {
    0x163c38: ('mov', 'r1, #0x10'),
    0x163c40: ('mov', 'r2, #0xc'),
    0x163c48: ('ldr', 'r3, [pc, #0x274]'),
    0x27a84: ('ldr', 'r1, [r6, #0x1c]'),
    0x27a88: ('rsb', 'r0, r4, r4, lsl #3'),
    0x27a8c: ('add', 'r1, r1, r0, lsl #2'),
    0x27a98: ('ldrsb', 'r2, [r1, #0x10]'),
    0x27aa0: ('strb', 'r2, [sp, #0x18]'),
    0x27aa8: ('add', 'r0, sp, #8'),
    0x27aac: ('bl', '#0x18dbb0'),
    0x27ab4: ('mov', 'r1, sp'),
    0x27ab8: ('bl', '#0x19b5b0'),
    0x19b5b8: ('mov', 'r6, r1'),
    0x19b5bc: ('ldrb', 'sl, [r6, #0x18]'),
    0x19b624: ('ldrb', 'r2, [r6, #0x18]'),
    0x19b638: ('add', 'r1, r6, #8'),
    0x19b63c: ('add', 'r0, r4, #1'),
    0x19b640: ('bl', '#0x18dbb0'),
    0x19b644: ('ldrb', 'r0, [r6, #0x18]'),
    0x19b648: ('strb', 'r0, [r4]'),
    0x1f2148: ('ldrb', 'r2, [r7]'),
    0x1f2150: ('strb', 'r2, [r6]'),
    0x1f2154: ('add', 'r1, r7, #1'),
    0x1f2158: ('add', 'r0, r6, #1'),
    0x1f215c: ('bl', '#0x1b06cc'),
    0x1b070c: ('mov', 'r2, r7'),
    0x1b0710: ('mov', 'r1, r6'),
    0x1b0714: ('mov', 'r0, r5'),
    0x1b0718: ('bl', '#0x18dbb0'),
    0x19b904: ('add', 'r3, r0, #1'),
    0x19b908: ('str', 'r3, [r1, #8]'),
    0x19b90c: ('ldrb', 'r3, [r0]'),
    0x19b914: ('strb', 'r3, [r1, #0xc]'),
    0x27e10: ('ldr', 'r4, [r0, #8]'),
    0x2844c: ('ldrsb', 'r2, [r4, #0xc]'),
    0x28450: ('ldr', 'r1, [r4, #8]'),
    0x283f4: ('add', 'r0, sp, #0x34'),
    0x283f8: ('bl', '#0x18dbb0'),
    0x27ef4: ('add', 'r1, sp, #0x2c'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands']) == expected,row
        anchors.append(row)
    assert im.disasm(0x163c48,0x163c4c)[0]['literal']['u32']==f'0x{BASE:08x}'
    uuid = im.read(ROW,16)
    assert uuid.hex() == '4946deb6385084a87b47ad25a76d1041'
    assert im.read(ROW+0x10,1)==b'\x10'
    assert 0x34-0x2c==8
    result={
        'scope':'Conditional saved-code UUID length transfer for row6, assuming successful registration and no runtime mutation of record/event before dispatch. Not an observed BLE event.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'saved_row6':im.span(ROW,0x1c),
        'uuid_length':16,
        'gui_packet_uuid_offset':8,
        'anchors':anchors,
        'windows':{
            'descriptor_and_row_copy':im.disasm(0x163c38,0x163c58)+im.disasm(0x27a84,0x27abc),
            'registration_record':im.disasm(0x19b5b0,0x19b5c4)+im.disasm(0x19b624,0x19b654),
            'event_copy':im.disasm(0x1f2148,0x1f217c)+im.disasm(0x1b06cc,0x1b071c),
            'queue_and_gui_copy':im.disasm(0x19b8f0,0x19b924)+im.disasm(0x27e08,0x27e30)+im.disasm(0x283f0,0x28400)+im.disasm(0x2844c,0x28458),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; saved ...a7 row length 16 reaches GUI packet+8 conditionally')


if __name__=='__main__':
    main()
