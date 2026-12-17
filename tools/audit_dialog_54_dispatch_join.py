#!/usr/bin/env python3
"""Prove the bounded raw-packet route to indirect callback 0x2f7ac0."""
import json
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x2f6a6c: ('add', 'r3, sp, #4'),
    0x2f6a7c: ('bl', '#0xee9b4'),
    0x2f6a9c: ('bl', '#0x28ed4'),
    0x2f6aa0: ('beq', '#0x2f6ab4'),
    0x2f6ab0: ('bl', '#0x2f70e4'),
    0x28ed4: ('ldr', 'r0, [sp, #4]'),
    0x28ed8: ('tst', 'r0, #1'),
    0x28edc: ('mov', 'pc, lr'),
    0x2f70ec: ('bl', '#0x2fd8d0'),
    0x2f70f0: ('ldrb', 'r1, [r0, #2]'),
    0x2f70f4: ('strb', 'r1, [sp, #0x12]'),
    0x2f70f8: ('ldrb', 'r2, [r0, #3]'),
    0x2f70fc: ('strb', 'r2, [sp, #0x13]'),
    0x2f7100: ('ldrb', 'r5, [r0, #4]'),
    0x2f7104: ('strb', 'r5, [sp, #0x14]'),
    0x2f7108: ('ldrb', 'r4, [r0, #5]'),
    0x2f710c: ('strb', 'r4, [sp, #0x15]'),
    0x2f7120: ('tst', 'r1, #0xf0'),
    0x2f7124: ('beq', '#0x2f71f4'),
    0x2f71f4: ('orr', 'r1, r2, r1, lsl #4'),
    0x2f71f8: ('cmp', 'r1, #0xf4'),
    0x2f71fc: ('bne', '#0x2f7244'),
    0x2f7244: ('cmp', 'r1, #0x74'),
    0x2f7248: ('bne', '#0x2f7270'),
    0x2f7270: ('add', 'r0, sp, #0x10'),
    0x2f7274: ('cmp', 'r1, #0x38'),
    0x2f7278: ('bne', '#0x2f72b0'),
    0x2f72b0: ('bl', '#0x2f7030'),
    0x2fd8d0: ('ldr', 'r1, [pc, #-0x84]'),
    0x2fd8d4: ('ldr', 'r0, [r1]'),
    0xc3124: ('mov', 'r5, #0'),
    0xc3128: ('mov', 'r4, r0'),
    0x2f7038: ('bl', '#0xc3124'),
    0x2f703c: ('ldrb', 'r2, [r4, #2]'),
    0x2f7040: ('ldrb', 'r0, [r4, #3]'),
    0x2f7048: ('orr', 'r1, r0, r2, lsl #4'),
    0x2f704c: ('and', 'r1, r1, #0xff'),
    0x2f7050: ('rsb', 'r1, r1, r1, lsl #2'),
    0x2f7054: ('ldr', 'sl, [pc, #0xbd8]'),
    0x2f7058: ('lsl', 'r1, r1, #3'),
    0x2f705c: ('ldrh', 'fp, [sl, r1]!'),
    0x2f7064: ('cmp', 'fp, #0'),
    0x2f7068: ('beq', '#0x2f709c'),
    0x2f709c: ('ldrh', 'fp, [sl, #8]'),
    0x2f70a0: ('cmp', 'fp, #0'),
    0x2f70a4: ('beq', '#0x2f70b4'),
    0x2f70a8: ('bl', '#0x2f976c'),
    0x2f70ac: ('blx', 'r1'),
    0x2f70b4: ('ldrh', 'fp, [sl, #0x10]'),
    0x2f976c: ('ldrb', 'r2, [r4, #5]'),
    0x2f9770: ('ldrb', 'r0, [r4, #4]'),
    0x2f9774: ('ldr', 'r1, [sl, #0xc]'),
    0x2f9778: ('orr', 'r0, r2, r0, lsl #8'),
}

WINDOWS = {
    'upstream_gate': (0x2f6a80, 0x2f6ab8),
    'packet_copy': (0x2f70e4, 0x2f7128),
    'ordinary_dispatch_branch': (0x2f71f4, 0x2f7280),
    'indirect_dispatcher': (0x2f7030, 0x2f70e4),
    'argument_helper': (0x2f976c, 0x2f9780),
    'global_buffer_getter': (0x2fd8d0, 0x2fd8dc),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors=[]
    for a, expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert im.disasm(0x2f7054,0x2f7058)[0]['literal']['u32']=='0x0085bb58'
    assert im.disasm(0x2fd8d0,0x2fd8d4)[0]['literal']['u32']=='0xc14616d4'
    base=0x85bb58
    assert (0x00 | (0x0a << 4)) & 0xff == 0xa0
    assert 0xa0 not in (0xf4,0x74,0x38)
    address=base+0xa0*0x18
    assert address==0x85ca58
    slots=[]
    counts=[0,0,0]
    text_end=BASES['text']+len(im.blobs['text'])
    for i in range(256):
        for j in range(3):
            a=base+i*0x18+j*8
            mask,callback=im.u32(a),im.u32(a+4)
            assert mask<=0xffff
            assert callback==0 or BASES['text']<=callback<text_end
            if mask or callback:counts[j]+=1
            if 0xa0<=i<=0xa4:
                slots.append({'index':i,'slot':j,'address':f'0x{a:08x}',
                              'mask':f'0x{mask:08x}',
                              'callback':f'0x{callback:08x}',
                              'bytes':im.span(a,8)['bytes_hex']})
    assert [im.u32(address+j*8) for j in range(3)]==[0,0xffff,0]
    assert im.u32(address+0xc)==0x2f7ac0
    assert (0x80<<8)|0x54==0x8054
    callers=im.branch_candidates([0x2f70e4,0x2f7030])
    assert [int(x['vma'],16) for x in callers['0x002f70e4']]==[0x2f6ab0]
    assert [int(x['vma'],16) for x in callers['0x002f7030']]==[0x2f72b0]
    result={
        'scope':'Conditional raw packet bytes object[+2..+5]=0a 00 80 54, with 0x2f6ab0 upstream gate passed. Static trusted sections only; no physical input or live state proof.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'table_base':f'0x{base:08x}',
        'table_span':im.span(base,256*0x18),
        'record_stride':0x18,
        'record_count':256,
        'nonempty_slots_by_position':counts,
        'candidate_record_index':0xa0,
        'candidate_record_address':f'0x{address:08x}',
        'candidate_and_neighbor_slots':slots,
        'input_packet_bytes_plus_2_to_plus_5':'0a 00 80 54',
        'callback_argument': '0x8054',
        'anchors':anchors,
        'direct_callers':callers,
        'windows':{name:im.disasm(a,b) for name,(a,b) in WINDOWS.items()},
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; 256 records; slot1 callback 0x2f7ac0(0x8054) conditional')


if __name__=='__main__':main()
