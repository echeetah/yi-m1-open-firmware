#!/usr/bin/env python3
"""Bounded offline evidence for directive section 14, without executing firmware."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha

GATE = 0xc09b4bbc
SELECTOR = 0xc09b5214
COUNTER = 0xc1513154
EXPECTED_GATE_SLOTS = [0xb3f88, 0xb4914, 0xb4d8c]
EXPECTED_GATE_XREFS = {
    0xb3f88: [0xb3898, 0xb3f04, 0xb4048, 0xb4068],
    0xb4914: [0xb4758, 0xb47d4, 0xb4a4c, 0xb4a80, 0xb4bd0],
    0xb4d8c: [0xb4c60],
}
ANCHORS = {
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0x18b78: ('ldr', 'r0, [r2]'),
    0xb3f04: ('ldr', 'r2, [pc, #0x7c]'),
    0xb3f08: ('b', '#0x18b70'),
    0xb3898: ('ldreq', 'r1, [pc, #0x6e8]'),
    0xb389c: ('ldreq', 'r0, [r1]'),
    0xb4048: ('ldr', 'r1, [pc, #-0xc8]'),
    0xb404c: ('ldr', 'r0, [r1]'),
    0xb4068: ('ldr', 'r6, [pc, #-0xe8]'),
    0xb40b0: ('ldr', 'r0, [r6]'),
    0xb4100: ('ldr', 'r1, [r6]'),
    0xb4758: ('ldr', 'sl, [pc, #0x1b4]'),
    0xb4760: ('ldr', 'r4, [sl]'),
    0xb47d4: ('ldr', 'r0, [pc, #0x138]'),
    0xb47d8: ('ldr', 'r4, [r0]'),
    0xb4a4c: ('ldr', 'r1, [pc, #-0x140]'),
    0xb4a50: ('bl', '#0xdd0c8'),
    0xdd0c8: ('ldr', 'r0, [r1]'),
    0xb4a80: ('ldr', 'r1, [pc, #-0x174]'),
    0xb4a84: ('bl', '#0x186368'),
    0x186368: ('ldr', 'r0, [r1]'),
    0xb4bd0: ('ldr', 'r5, [pc, #-0x2c4]'),
    0xb4bd4: ('ldr', 'r0, [r5]'),
    0xb4c60: ('ldr', 'r0, [pc, #0x124]'),
    0xb4c68: ('ldr', 'r5, [r0]'),
    0xfa78: ('mov', 'r1, #2'),
    0xfa7c: ('mov', 'r0, #1'),
    0xc19d8: ('str', 'r5, [r4]'),
    0xc19dc: ('bl', '#0xfa78'),
    0xc19e0: ('bl', '#0xb3f04'),
    0xef298: ('ldr', 'r1, [pc, #0x1ec]'),
    0xef2b4: ('ldr', 'r4, [pc, #0x1d0]'),
    0xef2c0: ('add', 'r0, r0, #1'),
    0xef2c8: ('cmp', 'r0, #0x3e8'),
    0xef2d4: ('strge', 'r0, [r1, #4]'),
    0xef2dc: ('strhge', 'r0, [r1]'),
    0x15110: ('ldr', 'r2, [pc, #0x204]'),
    0x1512c: ('bl', '#0x1969f0'),
    0x2fdfd0: ('mov', 'r0, #5'),
    0x2fdfd4: ('bl', '#0x2ff564'),
    0x2ff570: ('str', 'r0, [r1]'),
    0x2ff640: ('ldr', 'r0, [r6]'),
    0x2ff644: ('cmp', 'r0, #5'),
    0x2ff650: ('ldr', 'r0, [r6]'),
    0x2ff654: ('cmp', 'r0, #5'),
    0x2ff658: ('bleq', '#0x309c08'),
    0x309c0c: ('ldr', 'r5, [pc, #0x64]'),
    0x309c60: ('ldr', 'r2, [pc, #0x28]'),
    0x309c64: ('bl', '#0x309ca8'),
    0x309ca8: ('ldr', 'r1, [pc, #-0x1c]'),
    0x309cb0: ('stm', 'r5, {r1, r2}'),
    0x309cb4: ('mov', 'r4, #0'),
    0x309cb8: ('strb', 'r4, [r5, #8]'),
    0x309c68: ('ldr', 'r0, [pc, #0x28]'),
    0x309c6c: ('bl', '#0x2feac4'),
    0x2feac8: ('ldm', 'r0!, {r1, r2}'),
    0x2feacc: ('stmib', 'r5!, {r1, r2}'),
    0x2fead0: ('ldm', 'r0!, {r1, r2}'),
    0x2fead4: ('stmib', 'r5!, {r1, r2}'),
    0x2fead8: ('ldm', 'r0, {r1, r2}'),
    0x2feadc: ('stmib', 'r5, {r1, r2}'),
    0x19aa48: ('ldr', 'r4, [pc, #0x420]'),
    0x19aa50: ('ldrh', 'r4, [ip, r4]!'),
    0x19aa54: ('cmp', 'r4, r0'),
    0x19aa5c: ('ldr', 'ip, [ip, #4]'),
    0x19aa70: ('blx', 'ip'),
    0x19aa7c: ('cmp', 'r1, #0x15'),
    0x19ab64: ('ldr', 'r2, [pc, #0x318]'),
    0x19ab70: ('bl', '#0x19bed4'),
}


def slots(im, value):
    needle = struct.pack('<I', value)
    return {name: [BASES[name] + off for off in range(0, len(blob)-3, 4)
                   if blob[off:off+4] == needle]
            for name, blob in im.blobs.items()}


def pc_ldr_xrefs(im, slot):
    blob = im.blobs['text']
    base = BASES['text']
    found = []
    for off in range(0, len(blob)-3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base + off
        disp = word & 0xfff
        effective = pc + 8 + (disp if word & (1 << 23) else -disp)
        if effective == slot:
            found.append(im.disasm(pc, pc+4)[0])
    return found


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    assert im.u32(GATE) == 6 and im.u32(SELECTOR) == 5
    gate_slots = slots(im, GATE)
    assert gate_slots == {'text': EXPECTED_GATE_SLOTS, 'rodata': [], 'data': []}
    gate_xrefs = {f'0x{slot:08x}': pc_ldr_xrefs(im, slot) for slot in EXPECTED_GATE_SLOTS}
    for slot, pcs in EXPECTED_GATE_XREFS.items():
        assert [int(row['vma'], 16) for row in gate_xrefs[f'0x{slot:08x}']] == pcs
    selector_slots = slots(im, SELECTOR)
    assert selector_slots == {'text': [0xc1c5c], 'rodata': [], 'data': []}
    assert [int(row['vma'],16) for row in pc_ldr_xrefs(im,0xc1c5c)] == [0xc191c,0xc1950,0xc1a60]
    counter_slots = slots(im, COUNTER)
    assert counter_slots == {'text': [0xef48c], 'rodata': [], 'data': []}
    assert [int(row['vma'],16) for row in pc_ldr_xrefs(im,0xef48c)] == [0xef298,0xef2b4]
    assert im.u32(0x1531c) == 0xef2b0
    assert int(im.disasm(0x15110,0x15114)[0]['literal']['u32'],16) == 0xef2b0
    for pc,value in [(0x309c0c,0xc159c840),(0x309c60,0x01010603),
                     (0x309ca8,0x00000409),(0x309c68,0x85d854),
                     (0x19aa48,0x835658),(0x19ab64,0x19aa38)]:
        assert int(im.disasm(pc,pc+4)[0]['literal']['u32'],16) == value
    anchors = []
    for pc, expected in ANCHORS.items():
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,(hex(pc),row,expected)
        anchors.append(row)
    interface_bytes = struct.pack('<II',0x409,0x01010603)+b'\0'
    assert interface_bytes == bytes.fromhex('090400000306010100')
    endpoints = bytes.fromhex(im.span(0x85d854,24)['bytes_hex'])
    assert endpoints == bytes.fromhex('070501024000000007058202400000000705830340006400')
    entries=[]
    for i in range(21):
        addr=0x835658+i*12
        op,handler,tail=struct.unpack('<III',bytes.fromhex(im.span(addr,12)['bytes_hex']))
        assert op < 0x10000 and tail == 0
        im.span(handler,4)
        entries.append({'index':i,'address':f'0x{addr:08x}',
                        'opcode':f'0x{op:04x}','handler':f'0x{handler:08x}'})
    assert [(x['opcode'],x['handler']) for x in entries if x['opcode'] in
            ('0x1001','0x1002','0x1003','0x100c')] == [
                ('0x1001','0x0019ac74'),('0x1002','0x0019ac9c'),
                ('0x1003','0x0019acc8'),('0x100c','0x0019ae48')]
    callers=im.branch_candidates([0xb3f04])['0x000b3f04']
    assert len(callers)==17
    result={
        'scope':'section 14 bounded A32 literal/caller audit and static descriptor/table evidence; no target execution',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'gate_initial_span':im.span(GATE,4),
        'selector_initial_span':im.span(SELECTOR,4),
        'gate_aligned_exact_words':{k:[f'0x{x:08x}' for x in v] for k,v in gate_slots.items()},
        'gate_pc_relative_literal_xrefs':gate_xrefs,
        'selector_aligned_exact_words':{k:[f'0x{x:08x}' for x in v] for k,v in selector_slots.items()},
        'selector_pc_relative_literal_xrefs':pc_ldr_xrefs(im,0xc1c5c),
        'counter_aligned_exact_words':{k:[f'0x{x:08x}' for x in v] for k,v in counter_slots.items()},
        'counter_pc_relative_literal_xrefs':pc_ldr_xrefs(im,0xef48c),
        'counter_callback_pointer_span':im.span(0x1531c,4),
        'gate_wrapper_direct_callers':callers,
        'mode5_interface_descriptor_derived_bytes':interface_bytes.hex(),
        'mode5_endpoint_template_span':im.span(0x85d854,24),
        'opcode_dispatch_table':entries,
        'opcode_table_connectivity_limit':'Table and dispatch are byte-proven, but the path from USB bulk receive to 0x19aa38 is not established by this evidence.',
        'timer_source_limit':'Counter increments in callback 0xef2b0, whose address is stored for registration at 0x15110-2c; its cadence and hardware origin are not established.',
        'anchors':anchors,
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'anchors':len(anchors),'gate_slots':len(EXPECTED_GATE_SLOTS),
                      'gate_xrefs':sum(map(len,gate_xrefs.values())),
                      'opcode_entries':len(entries)},ensure_ascii=False))


if __name__=='__main__':
    main()
