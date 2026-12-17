#!/usr/bin/env python3
"""Verify lookup and same-event allocation for the subtype-6 cache gate."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

TABLE = 0xc1413458
ANCHORS = {
    0x27e24: ('ldrsb', 'r1, [r4, #0xc]'),
    0x27e28: ('ldr', 'r0, [r4, #8]'),
    0x27e30: ('mov', 'r2, #2'),
    0x27e34: ('bl', '#0x27600'),
    0x27e38: ('mov', 'r5, r0'),
    0x27e3c: ('bl', '#0x30ab50'),
    0x27e40: ('beq', '#0x27e88'),
    0x27e44: ('cmp', 'r5, #0'),
    0x27e48: ('bne', '#0x27e80'),
    0x27e4c: ('mov', 'r0, sp'),
    0x27e50: ('mov', 'r1, #0xb'),
    0x27e58: ('ldm', 'r4, {r0, r1}'),
    0x27e5c: ('stm', 'sp, {r0, r1}'),
    0x27e60: ('bl', '#0x2844c'),
    0x27e64: ('str', 'r2, [sp, #0x28]'),
    0x27e68: ('bl', '#0x28dec'),
    0x27e6c: ('mov', 'r0, #2'),
    0x27e70: ('bl', '#0xffac4'),
    0x27e74: ('bl', '#0x27570'),
    0x27e78: ('movs', 'r5, r0'),
    0x27e7c: ('beq', '#0x27f00'),
    0x27e80: ('mov', 'r0, #6'),
    0x27e84: ('b', '#0x27ef0'),
    0x27ef8: ('str', 'r0, [sp, #0x2c]'),
    0x27efc: ('bl', '#0x28410'),
    0x2762c: ('ldr', 'r2, [pc, #-0xd0]'),
    0x27630: ('mov', 'r1, #0x2c'),
    0x27634: ('mla', 'r7, r6, r1, r2'),
    0x27638: ('ldr', 'r1, [r7, #0x10]'),
    0x2763c: ('cmp', 'r1, #0'),
    0x27644: ('ldr', 'r1, [r7, #0x14]'),
    0x27648: ('cmp', 'r1, r5'),
    0x27654: ('add', 'r0, r7, #0x18'),
    0x27658: ('bl', '#0x1902d0'),
    0x27660: ('ldreq', 'fp, [r7, #0xc]'),
    0x2766c: ('cmp', 'r6, #0x10'),
    0x27684: ('mov', 'r0, fp'),
    0x27590: ('ldr', 'r2, [pc, #-0x34]'),
    0x2757c: ('bl', '#0x28458'),
    0x27594: ('mov', 'r1, #0x2c'),
    0x27598: ('mla', 'fp, r0, r1, r2'),
    0x275a0: ('ldr', 'r1, [fp, #0x10]'),
    0x275a4: ('cmp', 'r1, #0'),
    0x275a8: ('bne', '#0x275d0'),
    0x275ac: ('bl', '#0x16990c'),
    0x275b0: ('mov', 'r2, #0x2c'),
    0x275b4: ('bl', '#0x3564bc'),
    0x275bc: ('str', 'r0, [fp, #0x10]'),
    0x275c8: ('str', 'r4, [fp, #0xc]'),
    0x275fc: ('b', '#0x20e84'),
    0x3564c0: ('bl', '#0x18dbb0'),
    0x3564c4: ('mov', 'r0, #1'),
    0x20e90: ('mov', 'r0, r4'),
    0x20e94: ('pop', '{r4, r5, r6, r7, sl, fp, pc}'),
    0x30ab50: ('ldr', 'r0, [r4, #0x10]'),
    0x30ab54: ('cmp', 'r0, #0'),
    0xffac4: ('str', 'r0, [sp, #0x14]'),
    0xffac8: ('mov', 'r0, sp'),
    0x28458: ('mov', 'sl, r0'),
    0x16990c: ('mov', 'r1, sl'),
    0x169910: ('mov', 'r0, fp'),
    0x28df0: ('add', 'r0, sp, #0x18'),
    0x28df4: ('bl', '#0x18dbb0'),
    0x18df70: ('subs', 'r1, r1, #0xc'),
    0x18df74: ('mov', 'r2, #0'),
    0x18df78: ('blo', '#0x18dfe8'),
    0x18dfe8: ('adds', 'r1, r1, #0xc'),
    0x18dff0: ('str', 'r2, [r0], #4'),
    0x18dff4: ('subs', 'r1, r1, #1'),
    0xb3870: ('mov', 'r2, r4'),
    0xb3874: ('mov', 'r1, r8'),
    0x1902d0: ('mov', 'ip, r0'),
    0x1902dc: ('ldrb', 'r0, [ip], #1'),
    0x1902e0: ('ldrb', 'r3, [r1], #1'),
    0x1902e4: ('subs', 'r0, r0, r3'),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for a,expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    for a in (0x27590,0x2762c):
        assert im.disasm(a,a+4)[0]['literal']['u32']==f'0x{TABLE:08x}'
    assert im.disasm(0x2759c,0x275a0)[0]['literal']['u32']=='0xc150b264'
    calls=im.branch_candidates([0x27570,0x27600])
    assert [x['vma'] for x in calls['0x00027570']]==[
        '0x00027880','0x00027900','0x00027e74','0x00027f74']
    assert [x['vma'] for x in calls['0x00027600']]==[
        '0x00027e34','0x00027f34']
    result={
        'scope':'Saved-code lookup and same-event create fallback for c1413458. Allocation, runtime contents and first-pairing reachability remain conditional.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'table_address':f'0x{TABLE:08x}',
        'anchors':anchors,
        'direct_branch_candidates':calls,
        'windows':{
            'lookup':im.disasm(0x27600,0x2768c),
            'create':im.disasm(0x27570,0x27600) + im.disasm(0x3564bc,0x3564cc) + im.disasm(0x20e84,0x20e98),
            'candidate_record_construction':im.disasm(0x27e4c,0x27e78) + im.disasm(0xffac4,0xffad0) + im.disasm(0x28dec,0x28dfc) + im.disasm(0x16990c,0x169918),
            'zero_and_compare_helpers':im.disasm(0x18df70,0x18df8c) + im.disasm(0x18dfe8,0x18e000) + im.disasm(0xb3870,0xb387c) + im.disasm(0x1902d0,0x1902f8),
            'subtype6_existing_or_create':im.disasm(0x27e08,0x27e88) + im.disasm(0x27ef0,0x27f04),
            'analogous_subtype9_path':im.disasm(0x27f24,0x27f88),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; lookup and same-event create branch verified')


if __name__=='__main__':
    main()
