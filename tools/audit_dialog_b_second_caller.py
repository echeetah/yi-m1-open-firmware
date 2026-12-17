#!/usr/bin/env python3
"""Read-only proof of the second direct B=1 caller's screen and event guards."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x149c20: ('ldr', 'r0, [r6, #0x184]'),
    0x149c24: ('ldr', 'r2, [r0, #0x414]'),
    0x149c2c: ('blx', 'r2'),
    0x132d8c: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x132d98: ('ldr', 'r2, [r5, #0x5c]'),
    0x132da0: ('beq', '#0x132dac'),
    0x132dac: ('ldr', 'r2, [r5, #0x58]'),
    0x132db4: ('beq', '#0x132dc0'),
    0x132dc0: ('ldr', 'r2, [r1, #8]'),
    0x132dc4: ('subs', 'r2, r2, #0x56'),
    0x132dd0: ('subs', 'r2, r2, #0xc'),
    0x132de0: ('subs', 'r2, r2, r3'),
    0x132de8: ('subs', 'r2, r2, #0x4f'),
    0x132df0: ('subs', 'r2, r2, #1'),
    0x132df8: ('subs', 'r2, r2, #0x1f'),
    0x132e00: ('subs', 'r2, r2, #0x10'),
    0x132e08: ('subs', 'r2, r2, #1'),
    0x132e14: ('cmp', 'r2, r3'),
    0x132e18: ('blne', '#0x131cc8'),
    0x131cc8: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x131cd0: ('ldr', 'r4, [pc, #0xb64]'),
    0x131cdc: ('bl', '#0x3fdc14'),
    0x131ce0: ('ldr', 'r0, [r7, #8]'),
    0x131ce8: ('bl', '#0x17a258'),
    0x131cec: ('bhs', '#0x131d04'),
    0x131cf0: ('cmp', 'r0, #2'),
    0x131cf8: ('mov', 'r0, r7'),
    0x131cfc: ('bl', '#0x12ecf0'),
    0x17a258: ('sub', 'r1, r0, #1'),
    0x17a25c: ('cmp', 'r1, #0x3e'),
    0x12ecf0: ('push', '{r0, r4, r5, r6, r7, sl, fp, lr}'),
    0x12ed04: ('ldr', 'sl, [pc, #0x580]'),
    0x12ed0c: ('ldr', 'r1, [pc, #0x5a0]'),
    0x12ed10: ('ldr', 'r2, [r0, #8]'),
    0x12ed14: ('add', 'r0, r1, #0x26'),
    0x12ed18: ('mov', 'r1, #0x12'),
    0x12ed1c: ('bl', '#0x18e764'),
    0x12ed20: ('ldr', 'r1, [pc, #0x590]'),
    0x12ed28: ('add', 'r1, r0, r1'),
    0x12ed2c: ('mov', 'pc, r1'),
    0x12f11c: ('str', 'fp, [r7, #0x18]'),
    0x12f15c: ('ldr', 'r1, [sl]'),
    0x12f194: ('bl', '#0x1336e8'),
    0x12f198: ('bne', '#0x12f4f8'),
    0x12f19c: ('ldr', 'r1, [sl]'),
    0x12f200: ('subs', 'r1, r1, #0x1a00'),
    0x12f204: ('subsne', 'r1, r1, #0x400'),
    0x12f208: ('beq', '#0x12f22c'),
    0x12f21c: ('bl', '#0x1497ec'),
    0x12f220: ('ldr', 'r1, [sl]'),
    0x12f224: ('bl', '#0x1492fc'),
    0x12f22c: ('ldr', 'r0, [pc, #0x8c]'),
    0x12f240: ('bl', '#0x14bab0'),
    0x131ed0: ('ldr', 'sl, [pc, #0x968]'),
    0x131ed4: ('bl', '#0x14b5a4'),
    0x131ed8: ('subs', 'r0, r0, sl'),
    0x131ee0: ('subs', 'r0, r0, #8'),
    0x131ee4: ('beq', '#0x131fac'),
    0x131fac: ('bl', '#0x14b534'),
    0x131ffc: ('movs', 'sl, r0'),
    0x132000: ('bne', '#0x132064'),
    0x132004: ('ldr', 'r0, [r7, #0x18]'),
    0x132008: ('cmp', 'r0, #0'),
    0x132028: ('cmp', 'sl, #0'),
    0x132030: ('bl', '#0x15a5b0'),
    0x132034: ('subs', 'r0, r0, #6'),
    0x132038: ('moveq', 'r0, #0x1e00'),
    0x132040: ('cmp', 'r0, #1'),
    0x132044: ('moveq', 'r0, #0x2300'),
    0x132048: ('movne', 'r0, #0x1a00'),
    0x13204c: ('bl', '#0x3f83b8'),
    0x3f83b8: ('str', 'r0, [r4]'),
    0x14b5a8: ('ldr', 'r4, [pc, #0x16c]'),
    0x14b5d0: ('ldr', 'r0, [r4, r0, lsl #2]'),
    0x14bae0: ('str', 'r0, [ip]'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = image.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    literals = {
        0x131cd0: 0xc151475c, 0x12ed04: 0xc151475c,
        0x12ed0c: 0x61a1d4, 0x12ed20: 0x12ed30,
        0x131ed0: 0x400d0, 0x14b5a8: 0xc142459c,
    }
    for address, value in literals.items():
        assert int(image.disasm(address,address+4)[0]['literal']['u32'],16) == value
    pair = image.u32(0x61bb74)
    screen_zero = image.u32(0x61bb14)
    assert (pair, image.u32(pair), image.u32(pair+0x414)) == (0xc09ccc58, 0x1d00, 0x186118)
    assert (screen_zero, image.u32(screen_zero), image.u32(screen_zero+0x414)) == (0xc09b8088, 0, 0x132d8c)
    related_screens = []
    for index, expected_id, expected_pointer in [(16,0x1a00,0xc09c55e0),
                                                 (28,0x1e00,0xc09ce2e4),
                                                 (39,0x2300,0xc09c4d00)]:
        pointer = image.u32(0x61bb10+4*index)
        assert (pointer, image.u32(pointer)) == (expected_pointer, expected_id)
        related_screens.append({'index':index,'slot':image.span(0x61bb10+4*index,4),
                                'descriptor_id':image.span(pointer,4)})
    table = image.read(0x61a1d4,0x38)
    keys = list(table[0x26:0x38])
    assert keys == [1,2,3,4,5,6,0xe,0xf,0x10,0x29,0x2f,0x31,0x32,0x39,0x3a,0x3c,0x3d,0x3e]
    entries = []
    for index,key in enumerate(keys):
        offset = struct.unpack_from('<H',table,0x22-2*index)[0]
        entries.append({'event_code':key,'index':index,'halfword_offset':f'0x{offset:04x}',
                        'case_pc':f'0x{0x12ed30+offset:08x}'})
    assert entries[1]['case_pc']=='0x0012f11c'
    assert image.read(0xc09b5788,8).hex()=='0a000000d8000400'
    # A coherent small-code witness through the screen-0 wrapper's exceptional-code filters.
    residual = 2
    subtractions = [0x56,0xc,0xffbf,0x4f,1,0x1f,0x10,1]
    residuals = []
    for value in subtractions:
        residual = (residual-value)&0xffffffff
        residuals.append(f'0x{residual:08x}')
        assert residual != 0
    assert residual != 0xff63 and (2-1)<0x3e
    branches = image.branch_candidates([0x131cc8,0x12ecf0,0x14bab0])
    assert [x['vma'] for x in branches['0x00131cc8']] == ['0x00132e18']
    assert [x['vma'] for x in branches['0x0012ecf0']] == ['0x00131cfc','0x00132b18']
    assert [x['vma'] for x in branches['0x0014bab0']] == ['0x0012f240','0x001436f8']
    result = {
        'scope': 'Saved-image direct A32 route; live descriptor, event sources, helper return values, timing, persistence and indirect aliases remain unproven.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'registry': {
            'screen_zero': {'slot':image.span(0x61bb14,4),'id':image.span(screen_zero,4),
                            'callback':image.span(screen_zero+0x414,4)},
            'pair_screen': {'slot':image.span(0x61bb74,4),'id':image.span(pair,4),
                            'callback':image.span(pair+0x414,4)},
            'related_target_screen_ids':related_screens,
        },
        'event_table': image.span(0x61a1d4,0x38),
        'event_entries':entries,
        'screen_zero_event_2_filter_witness':{
            'required_context_fields': {'plus_0x5c':0,'plus_0x58':0},
            'successive_subtraction_residuals':residuals,
            'final_residual_not_0xff63':f'0x{residual:08x}',
            'small_code_range_test':'(2-1)<0x3e',
        },
        'packet_mapping_0a_to_400d8':image.span(0xc09b5788,8),
        'direct_branches': branches,
        'windows': {
            'screen_callback':image.disasm(0x132d8c,0x132e20),
            'small_event_forward':image.disasm(0x131cc8,0x131d04),
            'table_lookup':image.disasm(0x12ecf0,0x12ed30),
            'code_2_B_path':image.disasm(0x12f11c,0x12f244),
            'stack_code_400d8':image.disasm(0x131ecc,0x131ef0),
            'state_writer':image.disasm(0x131fac,0x13205c),
            'state_store_helper':image.disasm(0x3f83b8,0x3f83c4),
            'stack_pop':image.disasm(0x14b5a4,0x14b5d8),
        },
    }
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; screen 0 callback; event key 2 to conditional B=1')


if __name__=='__main__':
    main()
