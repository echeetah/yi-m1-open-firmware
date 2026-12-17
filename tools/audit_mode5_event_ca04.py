#!/usr/bin/env python3
"""Read-only decode of the dispatch-table entry reaching the USB router."""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES


def main():
    im = Image()
    table = [int.from_bytes(im.read(0x0001d1ac + 2*i, 2), 'little') for i in range(14)]
    targets = [0x0001d1b0 + 4*v for v in table]
    assert targets[4] == 0x0001d25c
    assert 0x0000ca04 - 0x0000ca00 == 4
    text = im.blobs['text']
    base = BASES['text']
    slots = {base + off for off in range(0, len(text)-3, 4)
             if struct.unpack_from('<I', text, off)[0] == 0x0000ca04}
    xrefs = []
    for off in range(0, len(text)-3, 4):
        word = struct.unpack_from('<I', text, off)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base + off
        disp = word & 0xfff
        slot = pc + 8 + (disp if word & (1 << 23) else -disp)
        if slot in slots:
            xrefs.append({'slot': f'0x{slot:08x}', 'instruction': im.disasm(pc, pc+4)[0]})
    assert len(slots) == 7 and len(xrefs) == 11
    ranges = {
        'record_type_and_subcode_dispatch': (0x000aa618, 0x000aa658),
        'ca_family_packet_builder': (0x0001de04, 0x0001de3c),
        'packet_builder_stack_helper': (0x0007fd2c, 0x0007fd38),
        'packet_builder_template_copy_helper': (0x00163544, 0x00163554),
        'packet_builder_conditional_callee_prologue': (0x000a9f7c, 0x000a9f90),
        'packet_halfword_store': (0x0010d8a0, 0x0010d8ac),
        'record_consumer_one': (0x00025d98, 0x00025dc8),
        'record_consumer_one_source_copy': (0x00025fd8, 0x00026044),
        'source_queue_argument_helper': (0x003502ec, 0x003502fc),
        'source_queue_entry': (0x001999c4, 0x00199a04),
        'record_consumer_two': (0x00026ae4, 0x00026b0c),
        'input_dispatcher_prefix': (0x0001dc18, 0x0001dc50),
        'input_dispatcher_to_router': (0x0001dd14, 0x0001dd44),
        'input_packet_helper': (0x0013d5dc, 0x0013d5e8),
        'forward_original_packet': (0x0001d730, 0x0001d768),
        'dispatcher_input_halfword': (0x0001cfd8, 0x0001d024),
        'dispatcher_outer_gate': (0x0001d0dc, 0x0001d114),
        'dispatcher_arithmetic': (0x0001d148, 0x0001d1ac),
        'jump_table_helper': (0x0001e490, 0x0001e49c),
        'router_case': (0x0001d25c, 0x0001d270),
        'event_match_callback': (0x0001bce8, 0x0001bd18),
        'event_comparison_helper': (0x003b9018, 0x003b9024),
        'event_reader': (0x00083ab0, 0x00083ae4),
        'event_arithmetic': (0x00035658, 0x00035674),
    }
    data = {
        'scope': 'A32 direct dispatch-table decode and exact aligned 0xca04 literal xrefs; does not identify a complete event producer chain',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'dispatch_halfword_table': {
            **im.span(0x0001d1ac, 28),
            'entries': [{'index': i, 'halfword': f'0x{v:04x}', 'target': f'0x{targets[i]:08x}'}
                        for i, v in enumerate(table)]},
        'ca04_literal_slots': [f'0x{x:08x}' for x in sorted(slots)],
        'ca04_pc_relative_xrefs': xrefs,
        'direct_call_sites': im.branch_candidates((0x000aa618, 0x0001de04, 0x0001dc18,
                                                   0x0001d730, 0x0001cfd8, 0x000b1c28)),
        'disassembly': {k: im.disasm(a,b) for k,(a,b) in ranges.items()},
    }
    assert im.disasm(0x0001de30,0x0001de34)[0]['mnemonic'] == 'orr'
    assert im.disasm(0x0010d8a0,0x0010d8a4)[0]['mnemonic'] == 'strh'
    path = Path(__file__).resolve().parents[1] / 'evidence' / 'mode5-event-ca04-171-v6.json'
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(path), 'event_code': '0x0000ca04',
                      'router_case': '0x0001d25c', 'literal_slots': len(slots),
                      'literal_xrefs': len(xrefs)}))


if __name__ == '__main__':
    main()
