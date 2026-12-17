#!/usr/bin/env python3
"""SHA-bound offline audit of the RC dial command's second-hop GUI queue route."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x155bf0: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x155c44: ('bl', '#0x739a4'),
    0x155c4c: ('ldr', 'r1, [pc, #0x254]'),
    0x155c50: ('mov', 'r2, #0x20'),
    0x155c54: ('bl', '#0x1569c0'),
    0x1569c0: ('str', 'r0, [r1]'),
    0x1569c8: ('movge', 'r0, r2'),
    0x1569cc: ('stmge', 'r7, {r0, r1}'),
    0x1568a0: ('ldr', 'r1, [pc, #-0xd8]'),
    0x1568fc: ('ldreq', 'ip, [r0, #0x38]'),
    0x156914: ('cmp', 'ip, #0'),
    0x15691c: ('mvn', 'r0, #0'),
    0x156938: ('ldr', 'r0, [r5]'),
    0x15693c: ('cmp', 'r0, #0x12'),
    0x156958: ('ldr', 'r1, [r5, #4]'),
    0x156960: ('ldr', 'r1, [r1]'),
    0x156964: ('sub', 'r0, r0, #0x13'),
    0x156968: ('bl', '#0x1623f8'),
    0x162410: ('bl', '#0x322414'),
    0x322414: ('mov', 'r4, r0'),
    0x162428: ('blx', 'r3'),
    0x162a4c: ('push', '{r5, lr}'),
    0x162a70: ('mov', 'r0, #0xd'),
    0x162a74: ('stm', 'sp, {r0, r5}'),
    0x162a78: ('ldr', 'r1, [pc, #0x58]'),
    0x162a80: ('mov', 'r2, sp'),
    0x162a84: ('bl', '#0x162ec4'),
    0x162ec8: ('mov', 'r3, #0x28'),
    0x162ecc: ('mov', 'r1, #0'),
    0x162ed0: ('mov', 'r0, #0x63'),
    0x162ed4: ('bl', '#0x14deec'),
    0x14df00: ('stm', 'r1, {r0, r2, r4, ip}'),
    0x14df1c: ('bl', '#0x14e4f8'),
    0x14df20: ('bl', '#0x18dbb0'),
    0x14df34: ('ldr', 'r1, [pc, #0x580]'),
    0x14df44: ('stm', 'sp, {r1, r2, r4, ip}'),
    0x14df4c: ('bl', '#0x26330'),
    0x26348: ('ldr', 'r0, [r5]'),
    0x2634c: ('str', 'r0, [sp, #8]'),
    0x26380: ('add', 'r0, sp, #0x18'),
    0x2638c: ('ldr', 'r7, [pc, #-0x7c4]'),
    0x263ec: ('mov', 'r2, #0x90'),
    0x263f0: ('bl', '#0x18dbb0'),
    0x25564: ('add', 'r0, sp, #0x14'),
    0x25568: ('mov', 'r1, #0x26'),
    0x2556c: ('bl', '#0x18df70'),
    0x25574: ('ldr', 'r6, [pc, #0x654]'),
    0x255e0: ('add', 'r7, sp, #0x14'),
    0x255fc: ('add', 'r0, sp, #0x18'),
    0x25600: ('mov', 'r2, #0x90'),
    0x25604: ('bl', '#0x18dbb0'),
    0x25620: ('ldr', 'r2, [pc, #0x580]'),
    0x25624: ('mov', 'r1, r7'),
    0x25628: ('bl', '#0x2670c'),
    0x2562c: ('bl', '#0x126d88'),
    0x2670c: ('ldr', 'r0, [r2]'),
    0x26710: ('mov', 'r2, #0x98'),
    0x252a8: ('add', 'r1, sp, #0x10'),
    0x252b0: ('ldr', 'r2, [pc, #0x8f0]'),
    0x252bc: ('bl', '#0x126e08'),
    0x252e0: ('ldr', 'r0, [sp, #0x10]'),
    0x25324: ('addeq', 'r0, sp, #8'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x18df74: ('mov', 'r2, #0'),
    0x18dfd0: ('stm', 'r0!, {r2, r3, ip}'),
    0x18dff0: ('str', 'r2, [r0], #4'),
}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors=[]
    for pc,expected in ANCHORS.items():
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,(hex(pc),row)
        anchors.append(row)
    assert im.u32(0x6b877c)==0x6b85db
    assert im.string(0x6b85db)=='RCSwitchDialMode'
    assert im.u32(0x6b8780)==0x155bf0
    assert im.u32(0x833044+13*4)==0x162a4c
    assert im.disasm(0x155c4c,0x155c50)[0]['literal']['u32']=='0xc1514b44'
    assert im.disasm(0x1568a0,0x1568a4)[0]['literal']['u32']=='0x006b86ac'
    assert im.disasm(0x14df34,0x14df38)[0]['literal']['u32']=='0x00002329'
    assert im.disasm(0x2638c,0x26390)[0]['literal']['u32']=='0xc14120d8'
    assert im.disasm(0x25574,0x25578)[0]['literal']['u32']=='0xc14120d8'
    assert im.disasm(0x25620,0x25624)[0]['literal']['u32']=='0xc14e1248'
    assert im.disasm(0x252b0,0x252b4)[0]['literal']['u32']=='0xc14e1248'
    result=dict(
        scope='Saved conditional second-hop route for one HTTP RC command through timer ring and GUI queue; no runtime execution claim.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        http_command_pair=im.span(0x6b877c,8),
        dispatch_table=im.span(0x833044,0x5c),
        selected_dispatch=dict(type='0x20',index=13,target='0x00162a4c'),
        nested_message=dict(message_id='0x00002329',inner_code='0x00000063',inner_length='0x28',ring_base='0xc14120d8',ring_record_length='0x90'),
        queue=dict(handle_word='0xc14e1248',transmitted_length='0x98',outer_first_word='0x00000000 on the visible zeroed local path',nested_message_at_outer_offset='+4'),
        windows={
            'http_handler':im.disasm(0x155bf0,0x155c5c),
            'pair_store':im.disasm(0x1569c0,0x1569d8),
            'http_dispatch':im.disasm(0x156890,0x156924)+im.disasm(0x156938,0x156970),
            'type_dispatch':im.disasm(0x1623f8,0x162430),
            'case_13':im.disasm(0x162a4c,0x162a8c),
            'event_adapter':im.disasm(0x162ec4,0x162edc),
            'packet_builder':im.disasm(0x14deec,0x14df54),
            'ring_producer':im.disasm(0x26330,0x2642c),
            'ring_consumer':im.disasm(0x25558,0x25640),
            'queue_receive':im.disasm(0x252a4,0x2532c),
            'zero_routine':im.disasm(0x18df70,0x18e000),
        },
        limitations=[
            'The HTTP parser, ring scheduling, queue creation and enqueue/receive all have runtime guards.',
            'Only the visible local first word is zero; unmodelled helper side effects or asynchronous writes are not globally excluded.',
            'The nested 0x2329/0x63 route is not evidence of GUI event 0x400d0 or confirmation 14fe54(1).',
            'Later GUI handlers and final event code must be checked separately on a coherent state.',
        ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('RC dial type 0x20 -> case 13 -> nested 0x2329/0x63 -> GUI queue; outer local word zero')


if __name__=='__main__': main()
