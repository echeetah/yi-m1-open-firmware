#!/usr/bin/env python3
"""Read-only audit of the mode-5 carrier NAND page DMA setup for request 0x16."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xc4c8: ('bl', '#0x61d4', None),
    0x613c: ('mov', 'r2, #0x208', None),
    0x6144: ('mov', 'r0, #1', None),
    0x6148: ('b', '#0x5f34', None),
    0x5f34: ('push', '{r0, r1, r4, r5, r6, lr}', None),
    0x5f74: ('cmp', 'r5, #0', None),
    0x5f7c: ('bl', '#0x2c50', None),
    0x5f88: ('mov', 'ip, #0', None),
    0x5f8c: ('stm', 'sp, {r5, ip}', None),
    0x5f90: ('mov', 'r3, r6', None),
    0x5f94: ('mov', 'r2, r4', None),
    0x5f98: ('ldr', 'r1, [pc, #0xf44]', '0x2180101c'),
    0x5f9c: ('mov', 'r0, #0x16', None),
    0x5fa0: ('bl', '#0x233fdc', None),
    0x5fa4: ('pop', '{r0, r1, r4, r5, r6, pc}', None),
    0x233ee4: ('mov', 'r2, r0', None),
    0x233ee8: ('mov', 'r0, #0', None),
    0x233eec: ('subs', 'r2, r2, #0xb', None),
    0x233efc: ('cmp', 'r2, #0xb', None),
    0x233f00: ('moveq', 'r2, #3', None),
    0x233f04: ('streq', 'r2, [r1]', None),
    0x233f08: ('movne', 'r0, #1', None),
    0x233f0c: ('bx', 'lr', None),
    0x233fec: ('ldr', 'r5, [sp, #0x34]', None),
    0x233ff8: ('bl', '#0x233ee4', None),
    0x23400c: ('ldr', 'r1, [pc, #0x49c]', '0x00840f38'),
    0x234010: ('add', 'fp, r1, r0, lsl #4', None),
    0x234014: ('ldr', 'r4, [fp, #4]', None),
    0x234018: ('cmp', 'r5, #1', None),
    0x23401c: ('orreq', 'r4, r4, #2', None),
    0x234020: ('ldr', 'r0, [fp]', None),
    0x234024: ('bl', '#0x235498', None),
    0x23402c: ('cmp', 'r5, #0xc', None),
    0x234030: ('beq', '#0x234020', None),
    0x234058: ('bl', '#0x233c6c', None),
    0x234084: ('bl', '#0x23552c', None),
    0x2340ac: ('bl', '#0x1959d4', None),
    0x2340bc: ('tst', 'r0, #2', None),
    0x234120: ('mov', 'r0, fp', None),
    0x233c70: ('cmp', 'r0, #0xb', None),
    0x233c74: ('bne', '#0x233ca8', None),
    0x233ca8: ('mov', 'r0, r2', None),
    0x2354a0: ('cmp', 'r5, #5', None),
    0x235500: ('add', 'r0, r5, #6', None),
    0x235524: ('mov', 'r0, #0xc', None),
    0x2355bc: ('sub', 'r0, r6, #6', None),
    0x235600: ('ldr', 'r2, [pc, #0x2d4]', '0x00840fa4'),
    0x235604: ('mov', 'r0, #0x2c', None),
    0x235608: ('mla', 'r0, r6, r0, r2', None),
    0x235610: ('ldr', 'r2, [r0]', None),
    0x235614: ('str', 'r1, [r2]', None),
    0x235644: ('ldr', 'ip, [r0, #4]', None),
    0x235648: ('str', 'r4, [ip]', None),
    0x235688: ('ldr', 'r2, [r0, #8]', None),
    0x23568c: ('strls', 'sl, [r2]', None),
    0x2356d4: ('ldrne', 'r3, [pc, #0x210]', '0x00008480'),
    0x2356d8: ('ldr', 'r1, [r0, #0x10]', None),
    0x2356e0: ('str', 'r3, [r1]', None),
    0x2356e4: ('ldr', 'r0, [r0, #0xc]', None),
    0x2356ec: ('str', 'fp, [r0]', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    anchors = {}
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == literal, (hex(pc), row)
        anchors[hex(pc)] = row
    assert 0x16 - 0xb == 0xb
    request_row = [im.u32(0x840f38 + 3*16 + j) for j in (0, 4, 8, 12)]
    assert request_row == [2, 0x00100231, 1, 0]
    assert (request_row[1] | 2) == 0x00100233
    assert 0x208 + 7 < 0x400
    dma_row = [im.u32(0x840fa4 + 2*0x2c + j) for j in (0, 4, 8, 12, 16)]
    assert dma_row == [0x300aa000, 0x300aa004, 0x300aa008,
                       0x300aa00c, 0x300aa020]
    result = {
        'scope': 'conditional 0x16 transfer from NAND page buffer into DMA channel 2 registers',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'request_0x16_table_row_index3': [hex(v) for v in request_row],
        'dma_channel2_register_row': [hex(v) for v in dma_row],
        'conditional_flow': [
            '5f34 receives write direction 1 from 613c, saves it on stack, passes FIFO 0x2180101c, buffer and 0x208 bytes to 233fdc.',
            '233ee4 maps request 0x16 to table index 3 and returns zero; its generic early reject cannot fire for this fixed code.',
            'Table row 3 selects logical channel 2 and flags 0x100231; write direction sets bit 2, giving 0x100233.',
            'If 235498 obtains channel 2 (return 8), 233c6c(0x16,0) returns zero and 23552c uses DMA register row 2.',
            '23552c writes FIFO address, translated buffer address, length, mode and control to 0x300aa000/04/08/20/0c on its normal channel-2 path.',
            '233fdc waits on 1959d4; 5f34 restores original r0 and discards the transport result.',
        ],
        'limits': [
            'Channel availability, DMA completion event, controller status and physical NAND commit were not observed.',
            'The page buffer pointer and controller state are runtime values; conditional register writes do not prove bytes reached NAND.',
            'No firmware or NAND operation was executed and no camera was accessed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
