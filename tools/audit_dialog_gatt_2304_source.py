#!/usr/bin/env python3
"""Byte-check the saved GATT-server 0x1005 -> 0x2304 -> AIC callback chain."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1f1b4c: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x1f1b58: ('mov', 'r5, r1'),
    0x1f1b5c: ('ldr', 'r7, [r1]'),
    0x1f1b90: ('subs', 'r0, r7, #0x1000'),
    0x1f1b94: ('cmp', 'r0, #7'),
    0x1f1ba4: ('ldrh', 'r1, [r1, r0]'),
    0x1f1ba8: ('add', 'pc, pc, r1, lsl #2'),
    0x1f1f70: ('ldr', 'r0, [r5, #0x1c]'),
    0x1f1fa4: ('bl', '#0x1f19b8'),
    0x1f1fa8: ('movs', 'r7, r0'),
    0x1f1fb0: ('ldrb', 'r2, [r7]'),
    0x1f1fb4: ('strb', 'r2, [r4, #0x26c]'),
    0x1f1fb8: ('add', 'r1, r7, #1'),
    0x1f1fbc: ('add', 'r0, r6, #1'),
    0x1f1fc0: ('bl', '#0x1b06cc'),
    0x1f1fd4: ('cmp', 'r0, #0'),
    0x1f1fd8: ('bne', '#0x1f201c'),
    0x1f2000: ('ldr', 'r1, [pc, #0x3a8]'),
    0x1f2004: ('add', 'r0, r4, #0x260'),
    0x1f2008: ('strh', 'r1, [r0]'),
    0x1f2010: ('str', 'r6, [r4, #0x264]'),
    0x1f2018: ('b', '#0x1f2284'),
    0x1f2284: ('ldr', 'r2, [r4, #0x268]'),
    0x1f2288: ('ldr', 'r1, [r4, #0x264]'),
    0x1f2290: ('ldrh', 'r0, [r0]'),
    0x1f2294: ('bl', '#0x19f718'),
    0x1f2374: ('ldr', 'r0, [pc, #0x80]'),
    0x1f237c: ('str', 'r0, [r4, #0xc]'),
    0x1f2384: ('bl', '#0x1d7dec'),
    0x19f730: ('ldr', 'r4, [r0, #4]'),
    0x19f794: ('cmp', 'r4, #0'),
    0x19f798: ('movne', 'r2, fp'),
    0x19f79c: ('movne', 'r1, sl'),
    0x19f7a0: ('movne', 'r0, r7'),
    0x19f7a4: ('blxne', 'r4'),
    0x19f2f4: ('mov', 'r6, r0'),
    0x19f324: ('str', 'r6, [r5, #4]'),
    0x19c7cc: ('ldr', 'ip, [pc, #0x26c]'),
    0x19c7d0: ('ldr', 'r3, [ip]'),
    0x19c7d8: ('bxne', 'r3'),
    0x19b2f0: ('ldr', 'r0, [pc, #0x6a8]'),
    0x19b2f4: ('bl', '#0x19c804'),
    0x19c808: ('mov', 'r5, r0'),
    0x19c86c: ('str', 'r5, [r4]'),
    0x19c868: ('ldr', 'r0, [pc, #0x1d8]'),
    0x19c870: ('bl', '#0x19f2f0'),
    0x19b2a8: ('ldrh', 'r4, [ip, r4]!'),
    0x19b2ac: ('cmp', 'r4, r0'),
    0x19b2b4: ('ldr', 'ip, [ip, #4]'),
    0x19b2c8: ('blx', 'ip'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    checked = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    table = [struct.unpack('<H',im.read(0x1f1bac+2*i,2))[0] for i in range(8)]
    assert table == [3,0x66,0x1ba,0x1ba,0x74,0xf0,0x181,0x197], table
    assert 0x1f1bb0+4*table[5] == 0x1f1f70
    assert im.disasm(0x1f2000,0x1f2004)[0]['literal']['u32'] == '0x00002304'
    assert im.disasm(0x1f2374,0x1f2378)[0]['literal']['u32'] == '0x001f1b4c'
    assert im.disasm(0x19f728,0x19f72c)[0]['literal']['u32'] == '0xc1559db8'
    assert im.disasm(0x19f328,0x19f32c)[0]['literal']['u32'] == '0x0019ef38'
    assert im.disasm(0x19c7cc,0x19c7d0)[0]['literal']['u32'] == '0xc1559044'
    assert im.disasm(0x19b2f0,0x19b2f4)[0]['literal']['u32'] == '0x0019b290'
    assert im.disasm(0x19c868,0x19c86c)[0]['literal']['u32'] == '0x0019c7cc'
    assert im.u32(0x83586c) == 0x2304 and im.u32(0x835870) == 0x19b84c
    source = 'C:/XC_ODM/sdk/SDK_selfcheck/src/EV9x_DevEnv/btstack/le/minios/gatt_app/aic_gatts.c'
    assert im.string(0x1f1e68) == source
    assert im.disasm(0x1f22b0,0x1f22b4)[0]['literal']['u32'] == '0x001f1e68'
    result = {'scope':'Conditional saved-code GATT callback event 0x1005 to internally synthesized ID 0x2304 and AIC dispatcher; external characteristic-write trigger and live registration unverified',
              'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
              'tool_sha256':sha(Path(__file__).read_bytes()),
              'anchors':checked,
              'switch_halfwords':im.span(0x1f1bac,16) | {'values':[f'0x{x:04x}' for x in table], 'case5_target':'0x001f1f70'},
              'source_path':{'span':im.span(0x1f1e68,len(source)+1),'string':source,'xref':im.disasm(0x1f22b0,0x1f22b4)[0]},
              'event_id_literal':im.disasm(0x1f2000,0x1f2004)[0],
              'aic_handler_row':{'id':im.span(0x83586c,4),'handler':im.span(0x835870,4)},
              'windows':{'gatt_callback_registration':im.disasm(0x1f2334,0x1f239c),
                         'event_switch':im.disasm(0x1f1b4c,0x1f1bbc),
                         'case5_uuid_payload':im.disasm(0x1f1f70,0x1f201c),
                         'emit':im.disasm(0x1f2284,0x1f229c),
                         'carrier_callback_registration':im.disasm(0x19b2e0,0x19b300)+im.disasm(0x19c804,0x19c894)+im.disasm(0x19f2f0,0x19f2fc)+im.disasm(0x19f314,0x19f330),
                         'carrier_callback_delivery':im.disasm(0x19f718,0x19f738)+im.disasm(0x19f794,0x19f7ac)+im.disasm(0x19c7cc,0x19c7e0)+im.disasm(0x19b290,0x19b2d0)}}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'checked {len(checked)} instruction anchors and case5 event bridge')


if __name__ == '__main__':
    main()
