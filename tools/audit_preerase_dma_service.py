#!/usr/bin/env python3
"""Read-only trusted-byte audit of the DMA service before PTBL erase candidate."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import Image

if len(sys.argv) != 2:
    raise SystemExit('usage: audit_preerase_dma_service.py OUTPUT.json')

im = Image()  # SHA-256 of each canonical section is checked by Image.
windows = {
    'nand_read_prefix': (0x67fc, 0x686c),
    'nand_status_and_dma_call': (0x6724, 0x6750),
    'read_status_helper': (0x63c8, 0x63f0),
    'dma_request': (0x5f34, 0x5fa8),
    'device_index': (0x233ee4, 0x233f10),
    'device_dispatch': (0x233fdc, 0x2340b8),
    'dma_channel_claim': (0x235498, 0x23552c),
    'dma_setup': (0x23552c, 0x235770),
    'erase_command_boundary': (0x6cbc, 0x6cd0),
}
rows = {name: im.disasm(*span) for name, span in windows.items()}
by_pc = {int(row['vma'], 16): row for group in rows.values() for row in group}

expected = {
    0x682c: ('strh', 'r7, [r0]'),
    0x6850: ('strh', 'r0, [r4]'),
    0x6860: ('bl', '#0x65b4'),
    0x6734: ('bl', '#0x63c8'),
    0x63d4: ('mov', 'r0, #0'),
    0x63d8: ('bl', '#0x5f34'),
    0x5f84: ('bl', '#0x2c9c'),
    0x5f9c: ('mov', 'r0, #0x16'),
    0x5fa0: ('bl', '#0x233fdc'),
    0x233eec: ('subs', 'r2, r2, #0xb'),
    0x233efc: ('cmp', 'r2, #0xb'),
    0x233f00: ('moveq', 'r2, #3'),
    0x233ff8: ('bl', '#0x233ee4'),
    0x234010: ('add', 'fp, r1, r0, lsl #4'),
    0x234014: ('ldr', 'r4, [fp, #4]'),
    0x234020: ('ldr', 'r0, [fp]'),
    0x234024: ('bl', '#0x235498'),
    0x234084: ('bl', '#0x23552c'),
    0x23406c: ('mov', 'ip, r0'),
    0x235500: ('add', 'r0, r5, #6'),
    0x23552c: ('push', '{r1, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x2355bc: ('sub', 'r0, r6, #6'),
    0x235600: ('ldr', 'r2, [pc, #0x2d4]'),
    0x235614: ('str', 'r1, [r2]'),
    0x235648: ('str', 'r4, [ip]'),
    0x23568c: ('strls', 'sl, [r2]'),
    0x2356e0: ('str', 'r3, [r1]'),
    0x2356e4: ('ldr', 'r0, [r0, #0xc]'),
    0x2356ec: ('str', 'fp, [r0]'),
    0x2356f4: ('bne', '#0x235764'),
    0x6cbc: ('mov', 'r0, #0x60'),
    0x6ccc: ('strh', 'r0, [r4, #0x10]'),
}
for pc, (mnemonic, operands) in expected.items():
    got = by_pc[pc]
    assert (got['mnemonic'], got['operands']) == (mnemonic, operands), (hex(pc), got)

literal_expected = {
    0x6824: 0x21801010,
    0x6848: 0x21801018,
    0x5f98: 0x2180101c,
    0x23400c: 0x00840f38,
    0x23559c: 0x00840fa4,
    0x6cc4: 0x21801000,
}
for pc, value in literal_expected.items():
    assert int(by_pc[pc]['literal']['u32'], 16) == value, hex(pc)

device_record = 0x00840f38 + 3 * 16
assert im.location(device_record)[0] == 'rodata'
device_words = struct.unpack('<4I', im.read(device_record, 16))
assert device_words == (2, 0x00100231, 1, 0)
dma_record = 0x00840fa4 + device_words[0] * 0x2c
assert im.location(dma_record)[0] == 'rodata'
dma_words = struct.unpack('<11I', im.read(dma_record, 44))
assert dma_words == (0x300aa000, 0x300aa004, 0x300aa008, 0x300aa00c,
                     0x300aa020, 0x300aa0fc, 0x300aa0f0, 0x300aa0f4,
                     6, 0x235330, 2)

out = {
    'kind': 'static_host_audit_no_firmware_execution',
    'section_hashes_verified': True,
    'instruction_anchors_checked': len(expected),
    'literal_anchors_checked': len(literal_expected),
    'derivation': {
        'device_request': '0x16 -> (0x16 - 0x0b) == 0x0b -> index 3 at 0x233f00',
        'dispatch': 'request 0x16 selects saved .rodata record index 3 at 0x840f68; its word0=2 and flags=0x00100231',
        'dma_service': '0x235498 conditionally yields channel id 8 for record word0=2; 0x23552c maps id 8 back to DMA descriptor index 2',
        'saved_device_record': { 'span': im.span(device_record, 16), 'words': [f'0x{x:08x}' for x in device_words]},
        'saved_dma_record': { 'span': im.span(dma_record, 44), 'words': [f'0x{x:08x}' for x in dma_words]},
        'frontier': '0x6ccc is a conditional erase-command MMIO store; it was not executed',
    },
    'windows': rows,
}
Path(sys.argv[1]).write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({k: out[k] for k in ('kind', 'instruction_anchors_checked', 'literal_anchors_checked')}))
