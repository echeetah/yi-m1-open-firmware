#!/usr/bin/env python3
"""Read-only 0x1112 producer and conditional registered callback path."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1d3d08: ('ldr', 'r5, [pc, #0x210]'),
    0x1d3d94: ('strb', 'r1, [r5, #0x88]'),
    0x1d3d98: ('ldr', 'r1, [pc, #0x190]'),
    0x1d3d9c: ('add', 'r0, r5, #0x78'),
    0x1d3da0: ('str', 'r1, [r5, #0x84]'),
    0x1d3da4: ('bl', '#0x1def3c'),
    0x1def64: ('ldr', 'r5, [pc, #0x194]'),
    0x1defb0: ('mov', 'r1, r7'),
    0x1defb8: ('bl', '#0x1f09a8'),
    0x1df92c: ('mov', 'sl, r1'),
    0x1df930: ('ldr', 'r0, [sl, #0x14]'),
    0x1df934: ('ldr', 'r0, [r0, #4]'),
    0x1df93c: ('bl', '#0x1deef4'),
    0x1df940: ('movs', 'r7, r0'),
    0x1deef8: ('ldr', 'r1, [pc, #-0x16c]'),
    0x1def14: ('ldreq', 'r2, [pc, #0x194]'),
    0x1def20: ('ldreq', 'r0, [pc, #-0x16c]'),
    0x1def2c: ('ldreq', 'r1, [pc, #0x180]'),
    0x1df954: ('ldr', 'r1, [pc, #0x214]'),
    0x1df958: ('ldr', 'r0, [sl]'),
    0x1df960: ('subs', 'r0, r0, r1'),
    0x1df970: ('ldrb', 'r1, [r1, r0]'),
    0x1df974: ('add', 'pc, pc, r1, lsl #2'),
    0x1df994: ('mov', 'r0, r7'),
    0x1df998: ('bl', '#0x1dfd48'),
    0x1dfd54: ('ldr', 'r6, [r5, #0x88]'),
    0x1dfd58: ('ldr', 'r1, [r5]'),
    0x1dfd5c: ('ldrb', 'r0, [r6]'),
    0x1dfd60: ('ldr', 'r2, [r1, #0xc]'),
    0x1dfd64: ('add', 'r4, r0, #0x1100'),
    0x1dfd68: ('str', 'r4, [r5, #0x90]'),
    0x1dfd6c: ('str', 'r2, [r5, #0x9c]'),
    0x1dfd9c: ('cmp', 'r0, #0x1d'),
    0x1dfdac: ('ldrh', 'r3, [r3, r0]'),
    0x1dfdb0: ('add', 'pc, pc, r3, lsl #2'),
    0x1e017c: ('ldrh', 'r0, [r5, #0x8c]'),
    0x1e0184: ('blo', '#0x1e02d0'),
    0x1e01a8: ('b', '#0x1dfeb4'),
    0x1dfebc: ('b', '#0x1e02d0'),
    0x1e02d0: ('mov', 'r1, #9'),
    0x1e0394: ('ldr', 'r0, [pc, #0x44]'),
    0x1e0398: ('add', 'r0, r5, r0'),
    0x1e039c: ('bl', '#0x1e0438'),
    0x1e0444: ('ldrb', 'r3, [r2, #4]'),
    0x1e0448: ('subs', 'r1, r1, #2'),
    0x1e044c: ('subs', 'r3, r3, #3'),
    0x1e0454: ('beq', '#0x1e0468'),
    0x1e0474: ('ldrb', 'r3, [r3, r1]'),
    0x1e0478: ('add', 'pc, pc, r3, lsl #2'),
    0x1e048c: ('strb', 'r0, [r2, #4]'),
    0x1e0490: ('ldrb', 'r1, [r2, #0xc]'),
    0x1e0494: ('ldr', 'r0, [r2]'),
    0x1e0498: ('bl', '#0x1e081c'),
    0x1e0824: ('ldr', 'r5, [pc, #0x2e4]'),
    0x1e0834: ('ldrb', 'r0, [r4, #0x10]'),
    0x1e0838: ('tst', 'r0, r7'),
    0x1e083c: ('ldrne', 'r2, [r4, #0xc]'),
    0x1e0840: ('addne', 'r1, r6, #0x90'),
    0x1e0844: ('movne', 'r0, r6'),
    0x1e0848: ('blxne', 'r2'),
    0x1da5ac: ('bl', '#0x18e764'),
    0x1dabc4: ('bl', '#0x1dcf60'),
    0x1d9624: ('mov', 'r1, #2'),
    0x1d9628: ('bl', '#0x1d4e1c'),
    0x1d4e2c: ('bl', '#0x1deef4'),
    0x1d4e4c: ('mov', 'r1, r5'),
    0x1d4e54: ('bl', '#0x1df140'),
    0x1df184: ('cmp', 'r7, #2'),
    0x1df188: ('ldreq', 'r0, [pc, #-0x124]'),
    0x1df18c: ('addeq', 'r5, r4, r0'),
    0x1df1e8: ('ldr', 'r0, [pc, #0x31c]'),
    0x1df1ec: ('add', 'r1, r4, r0'),
    0x1df1f8: ('ldrls', 'r0, [pc, #-0x194]'),
    0x1df1fc: ('addls', 'r0, r4, r0'),
    0x1df208: ('movls', 'r2, #3'),
    0x1df20c: ('strbls', 'r2, [r1, #4]'),
    0x1df210: ('strbls', 'r2, [r0, #4]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    literals = {
        'registration_context': im.disasm(0x1d3d08, 0x1d3d0c)[0]['literal'],
        'callback_target': im.disasm(0x1d3d98, 0x1d3d9c)[0]['literal'],
        'listener_list': im.disasm(0x1def64, 0x1def68)[0]['literal'],
        'outer_event_base': im.disasm(0x1df954, 0x1df958)[0]['literal'],
        'delivery_context_offset': im.disasm(0x1e0394, 0x1e0398)[0]['literal'],
        'consumer_list': im.disasm(0x1e0824, 0x1e0828)[0]['literal'],
        'lookup_base': im.disasm(0x1deef8, 0x1deefc)[0]['literal'],
        'lookup_connection_offset': im.disasm(0x1def14, 0x1def18)[0]['literal'],
        'lookup_context_offset_1': im.disasm(0x1def20, 0x1def24)[0]['literal'],
        'lookup_context_offset_2': im.disasm(0x1def2c, 0x1def30)[0]['literal'],
        'state_writer_delivery_offset': im.disasm(0x1df188, 0x1df18c)[0]['literal'],
        'state_writer_neighbor_offset': im.disasm(0x1df1e8, 0x1df1ec)[0]['literal'],
        'state_writer_second_delivery_offset': im.disasm(0x1df1f8, 0x1df1fc)[0]['literal'],
    }
    assert [int(v['u32'], 16) for v in literals.values()] == [
        0xc14545ac, 0x1da4c0, 0xc14575f4, 0x301, 0x1048, 0xc14575f4,
        0xc144f21c, 0x12ac, 0x55c4, 0x818,
        0x1048, 0x1020, 0x1048]
    canonical_context = 0xc144f21c + 0x12ac + 0x55c4 + 0x818
    assert canonical_context == 0xc14562a4
    assert 0x78 + 0xc == 0x84 and 0x78 + 0x10 == 0x88
    assert 0x90 + 0xc == 0x9c
    outer_table = list(im.read(0x1df978, 6))
    assert outer_table[4] == 1
    assert 0x1df97c + outer_table[4] * 4 == 0x1df980  # outer event 0x305
    assert 0x1100 + 0x12 == 0x1112
    assert (0x1112 - 0x1152 + 0x51) == 0x11
    opcode_table_address = 0x1dfdb4 + 0x11 * 2
    opcode_offset = int.from_bytes(im.read(opcode_table_address, 2), 'little')
    assert opcode_table_address == 0x1dfdd6 and opcode_offset == 0xf1
    assert 0x1dfdb8 + opcode_offset * 4 == 0x1e017c
    delivery_table = list(im.read(0x1e047c, 10))
    assert delivery_table[9 - 2] == 2
    assert 0x1e0480 + delivery_table[7] * 4 == 0x1e0488
    callers = im.branch_candidates([0x1dfd48, 0x1e081c, 0x1da4c0])
    assert [r['vma'] for r in callers['0x001dfd48']] == ['0x001df998']
    assert [r['vma'] for r in callers['0x001da4c0']] == ['0x001d570c', '0x001ec934']
    windows = {}
    for name, start, end in (
        ('callback_registration', 0x1d3d04, 0x1d3dc4),
        ('list_insertion', 0x1def3c, 0x1defdc),
        ('outer_event_ingress', 0x1df924, 0x1df9a0),
        ('att_event_construction', 0x1dfd48, 0x1dfd78),
        ('opcode_dispatch', 0x1dfd88, 0x1dfdb4),
        ('opcode_12_handler', 0x1e017c, 0x1e01ac),
        ('delivery_call', 0x1e02d0, 0x1e02d8),
        ('delivery_state_switch', 0x1e0438, 0x1e049c),
        ('callback_list_consumer', 0x1e081c, 0x1e085c),
        ('att_write_handler', 0x1dab88, 0x1dabcc),
        ('mask_2_state_writer_caller', 0x1d9618, 0x1d9630),
        ('state_writer_bridge', 0x1d4e1c, 0x1d4e6c),
        ('state_3_writer', 0x1df140, 0x1df234),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'A conditional structural chain from outer event 0x305 and ATT opcode 0x12 to 0x1112 event construction, then registered callback delivery',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'literals': literals,
        'direct_callers': callers,
        'outer_event_0x305_target': '0x001df980',
        'opcode_0x12_event': '0x1112',
        'opcode_0x12_handler': '0x001e017c',
        'opcode_0x12_pointer_source': 'p=[[outer_event+0x14]+4]; context=0x1deef4(p); [event_0x1112+0xc]=[[context]+0xc]',
        'canonical_type_2_context_if_lookup_succeeds': f'0x{canonical_context:08x}',
        'canonical_context_measurement_addresses': {
            'context_first_word': f'0x{canonical_context:08x}',
            'event_code': f'0x{canonical_context+0x90:08x}',
            'event_connection_pointer': f'0x{canonical_context+0x9c:08x}',
            'delivery_object': f'0x{canonical_context+0x1048:08x}',
            'delivery_state': f'0x{canonical_context+0x104c:08x}',
            'delivery_mask': f'0x{canonical_context+0x1054:08x}',
        },
        'delivery_with_context_state_3_and_mask_bit_2': '0x1e0438 -> 0x1e0488 -> 0x1e081c -> registered 0x1da4c0',
        'conditional_state_3_writer': '0x1d9628 passes mask 2 via 0x1d4e1c to 0x1df140; if the two checked state bytes are <=2 on the type-2 path, 0x1df20c/0x1df210 writes 3 to context+0x1024 and context+0x104c',
        'windows': windows,
        'limits': [
            'The call path through 0x1e0438 to 0x1e081c depends on a runtime context state and event mask; they are not measured.',
            'A conditional writer of delivery state 3 is found, but its entry path and agreement with a later opcode 0x12 event are not established.',
            'The origin and value of [lookup_result] and [[lookup_result]+0xc] are not resolved; equality to c14504c8 is not proven.',
            'The event source and service/attribute/security guards before first pairing are not observed.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows),
                      'event': '0x1112', 'registered_callback': '0x001da4c0'}, ensure_ascii=False))


if __name__ == '__main__':
    main()
