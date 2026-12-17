#!/usr/bin/env python3
"""Read-only A32 check: the ...a7 guard alone does not choose ...a0 direct confirmation."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x1500fc: ('ldr', 'r5, [r0, #4]'),
    0x150100: ('bl', '#0x14ebec'),
    0x150104: ('bl', '#0xe948'),
    0x14ebec: ('ldr', 'r1, [pc, #0x128]'),
    0x14ebf0: ('b', '#0xf10c'),
    0xf10c: ('ldr', 'r0, [r1]'),
    0xe948: ('mov', 'r7, r0'),
    0x15019c: ('add', 'r0, sp, #0x90'),
    0x1501c4: ('bl', '#0x1902f8'),
    0x1501c8: ('movs', 'r6, r0'),
    0x1501d0: ('beq', '#0x150244'),
    0x150244: ('cmp', 'r7, #1'),
    0x150248: ('beq', '#0x150260'),
    0x15024c: ('bl', '#0x14b858'),
    0x150250: ('cmp', 'r0, #0'),
    0x150254: ('bne', '#0x150260'),
    0x150258: ('bl', '#0x150b84'),
    0x15025c: ('beq', '#0x150284'),
    0x14b858: ('ldr', 'r1, [pc, #0x914]'),
    0x14b85c: ('b', '#0xf10c'),
    0x150b84: ('mov', 'r4, lr'),
    0x150b88: ('bl', '#0x14e770'),
    0x150b8c: ('cmp', 'r0, #1'),
    0x14e770: ('mov', 'r2, #8'),
    0x14e774: ('b', '#0x14e69c'),
    0x14e69c: ('ldr', 'r1, [pc, #0x654]'),
    0x14e6a0: ('ldr', 'r0, [r1, r2]'),
    0x150260: ('cmp', 'r6, #3'),
    0x150264: ('beq', '#0x150284'),
    0x150278: ('cmp', 'r6, #0'),
    0x15027c: ('bne', '#0x150818'),
    0x150280: ('b', '#0x15038c'),
    0x1502b0: ('subs', 'r6, r6, #0'),
    0x1502b4: ('beq', '#0x150300'),
    0x150300: ('bl', '#0x163a64'),
    0x150304: ('cmp', 'r0, #0'),
    0x150308: ('bne', '#0x15023c'),
    0x15031c: ('bl', '#0x1900c0'),
    0x150320: ('cmp', 'r0, #0'),
    0x150324: ('bne', '#0x1503cc'),
    0x150368: ('cmp', 'r7, #1'),
    0x15036c: ('beq', '#0x15037c'),
    0x150370: ('bl', '#0x14b858'),
    0x150374: ('cmp', 'r0, #0'),
    0x150378: ('beq', '#0x150398'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x1507c4: ('moveq', 'r0, #1'),
    0x1507c8: ('streq', 'r0, [r1, #0x24]'),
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
    literals = {0x14ebec: 0xc1514a28, 0x14b858: 0xc1514a14,
                0x14e69c: 0xc09c1c54}
    for address, value in literals.items():
        assert int(image.disasm(address,address+4)[0]['literal']['u32'],16) == value
    assert image.u32(0xc09c1c5c) == 1
    result = {
        'scope': 'One consistent subtype-5 UUID-index-0 local state after ...a7 guard setup. Does not prove runtime initial A/B values, delivery, helper returns, or no transitive/async writers.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literals': {f'0x{k:08x}':f'0x{v:08x}' for k,v in literals.items()},
        'C_data_initializer': image.span(0xc09c1c5c,4),
        'consistent_state': {
            'UUID_index': 0, 'r6': 0,
            'A_c1514a28': 0, 'B_c1514a14': 0, 'C_c09c1c5c': 1,
            'guard_c1433f94': 1, 'guard_c1434448': 0,
            'direct_branch': 'not selected at 0x150244..0x150280',
            'conditional_screen_branch': '0x150398 -> 0x1862fc(1), if 0x163a64=0 and 0x1900c0=0 and later B remains zero',
        },
        'windows': {
            'A_sample': image.disasm(0x1500fc,0x150108),
            'A_getter': image.disasm(0x14ebec,0x14ebf4),
            'B_getter': image.disasm(0x14b858,0x14b860),
            'C_getter': image.disasm(0x150b84,0x150b94),
            'C_base': image.disasm(0x14e69c,0x14e6a8),
            'BLE_decision': image.disasm(0x150244,0x150288),
            'screen_path': image.disasm(0x150300,0x1503a0),
            'a7_guard_store': image.disasm(0x1507b8,0x1507cc),
        },
    }
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; A=0,B=0,C=1,G=1 leaves direct BLE branch unselected')


if __name__ == '__main__':
    main()
