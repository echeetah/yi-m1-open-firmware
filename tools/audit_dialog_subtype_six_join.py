#!/usr/bin/env python3
"""Read-only trace from GATT event 0x2305 to conditional GUI subtype 6."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha

ANCHORS = {
    0x19b2a0: ('ldr', 'r4, [pc, #0x6f0]'),
    0x19b2a8: ('ldrh', 'r4, [ip, r4]!'),
    0x19b2b4: ('ldr', 'ip, [ip, #4]'),
    0x19b2c8: ('blx', 'ip'),
    0x19b8f4: ('ldr', 'r1, [pc, #0xe4]'),
    0x19b8fc: ('str', 'r2, [r1]'),
    0x19b904: ('add', 'r3, r0, #1'),
    0x19b908: ('str', 'r3, [r1, #8]'),
    0x19b90c: ('ldrb', 'r3, [r0]'),
    0x19b914: ('strb', 'r3, [r1, #0xc]'),
    0x19b91c: ('mov', 'r0, #0x1f'),
    0x19b920: ('b', '#0x19a014'),
    0x19a06c: ('stmib', 'r5, {r6, r7, sl}'),
    0x19a078: ('bl', '#0x199894'),
    0x19a0ac: ('bl', '#0x1999c4'),
    0x19a0b8: ('ldreq', 'r2, [r1, #4]'),
    0x19a0bc: ('streq', 'r2, [r5, #4]'),
    0x19a0c0: ('ldreq', 'r2, [r1, #8]'),
    0x19a0c4: ('streq', 'r2, [r5, #8]'),
    0x281b8: ('bl', '#0x19a094'),
    0x281c4: ('ldr', 'r0, [sp, #0x54]'),
    0x281cc: ('subs', 'r0, r0, #0x18'),
    0x281d8: ('add', 'r1, pc, #4'),
    0x281dc: ('ldrb', 'r1, [r1, r0]'),
    0x281e0: ('add', 'pc, pc, r1, lsl #2'),
    0x28248: ('add', 'r0, sp, #0x50'),
    0x2824c: ('bl', '#0x27e08'),
    0x27e10: ('ldr', 'r4, [r0, #8]'),
    0x27e14: ('add', 'r0, sp, #0x2c'),
    0x27e1c: ('bl', '#0x2844c'),
    0x27e20: ('bl', '#0x283f0'),
    0x2844c: ('ldrsb', 'r2, [r4, #0xc]'),
    0x28450: ('ldr', 'r1, [r4, #8]'),
    0x283f4: ('add', 'r0, sp, #0x34'),
    0x283f8: ('bl', '#0x18dbb0'),
    0x27e34: ('bl', '#0x27600'),
    0x27e3c: ('bl', '#0x30ab50'),
    0x27e40: ('beq', '#0x27e88'),
    0x27e44: ('cmp', 'r5, #0'),
    0x27e48: ('bne', '#0x27e80'),
    0x27e80: ('mov', 'r0, #6'),
    0x27e84: ('b', '#0x27ef0'),
    0x27eec: ('mov', 'r0, #7'),
    0x27ef8: ('str', 'r0, [sp, #0x2c]'),
    0x27efc: ('bl', '#0x28410'),
    0x28414: ('ldr', 'r0, [pc, #-0x2c8]'),
    0x150104: ('bl', '#0xe948'),
    0x150114: ('bl', '#0x3bfe18'),
    0x150118: ('add', 'pc, pc, r1, lsl #2'),
    0x1507b0: ('mov', 'r0, #6'),
    0x1507b4: ('bl', '#0x150838'),
    0x1507c4: ('moveq', 'r0, #1'),
    0x1507c8: ('streq', 'r0, [r1, #0x24]'),
    0x1f19ec: ('ldrh', 'r6, [r0, #0x22]'),
    0x1f1a04: ('strne', 'r1, [r3]'),
    0x1f2078: ('tst', 'r0, #0x10'),
    0x1f2088: ('ldr', 'r1, [pc, #0x324]'),
    0x1f2148: ('ldrb', 'r2, [r7]'),
    0x1f2154: ('add', 'r1, r7, #1'),
    0x1f2158: ('add', 'r0, r6, #1'),
    0x1f215c: ('bl', '#0x1b06cc'),
    0x1f2198: ('strh', 'r1, [r0]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x19b2a0, 0x19b2a4)[0]['literal']['u32'] == '0x00835824'
    assert im.disasm(0x19b8f4, 0x19b8f8)[0]['literal']['u32'] == '0xc1558fec'
    assert im.disasm(0x28414, 0x28418)[0]['literal']['u32'] == '0x00200102'
    assert im.disasm(0x1f2088, 0x1f208c)[0]['literal']['u32'] == '0x00002305'
    callback_row = im.span(0x835824 + 7*12, 12)
    assert callback_row['bytes_hex'] == '05230000f0b8190000000000'
    b = im.read(0x281e4, 11)
    assert b.hex() == '33030c10140202181b2023'
    targets = {f'0x{i+0x18:02x}': f'0x{0x281e8+v*4:08x}' for i,v in enumerate(b)}
    assert targets['0x1f'] == '0x00028248'
    assert im.read(0x15011c, 16).hex() == '0300be0105000b0050011f00a401bb01'
    assert 0x150120 + struct.unpack('<8H', im.read(0x15011c, 16))[6]*4 == 0x1507b0
    result = {
        'scope': 'Conditional saved-code chain 0x2305 to subtype 6 and its GUI consumer; not proof of live first-pairing reachability or UUID match.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'callback_row_0x2305': callback_row,
        'queue_type_switch': {'bytes': im.span(0x281e4, 11), 'targets': targets},
        'gui_subtype_switch': im.span(0x15011c, 16),
        'payload_offsets': {'queue_record_type': '+4', 'queue_record_pointer': '+8',
                            'packet_subtype': 'sp+0x2c', 'packet_data': 'sp+0x34',
                            'gui_uuid': 'event+8'},
        'windows': {
            'gatt_descriptor_branch': im.disasm(0x1f1f94, 0x1f1fe0) + im.disasm(0x1f201c, 0x1f20a8) + im.disasm(0x1f2148, 0x1f21a4),
            'event_callback': im.disasm(0x19b8f0, 0x19b924),
            'queue_send_receive': im.disasm(0x19a014, 0x19a094) + im.disasm(0x19a094, 0x19a0dc),
            'queue_dispatch': im.disasm(0x281a8, 0x28254),
            'subtype6_builder': im.disasm(0x27e08, 0x27e8c) + im.disasm(0x27ee8, 0x27f04) + im.disasm(0x283f0, 0x28420) + im.disasm(0x2844c, 0x28458),
            'gui_consumer': im.disasm(0x1500fc, 0x150120) + im.disasm(0x1507b0, 0x1507d0),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} anchors; 0x2305 -> queue 0x1f -> conditional subtype 6; payload bridge')


if __name__ == '__main__':
    main()
