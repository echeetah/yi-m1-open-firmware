#!/usr/bin/env python3
"""Read-only evidence for the second writer of C=[c09c1c54+8]."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

BASE = 0xc09c1c54
LITERAL = 0x14ecf8
ANCHORS = {
    0x14e69c: ('ldr', 'r1, [pc, #0x654]'),
    0x14e6a0: ('ldr', 'r0, [r1, r2]'),
    0x14e814: ('ldr', 'r4, [pc, #0x4dc]'),
    0x14e818: ('mov', 'r0, #0'),
    0x14e820: ('str', 'r0, [r4, #8]'),
    0x14e8b4: ('ldr', 'r4, [pc, #0x43c]'),
    0x14e8bc: ('add', 'r0, r4, #8'),
    0x14e8c0: ('bl', '#0x265b8'),
    0x265b8: ('push', '{r4, lr}'),
    0x265c0: ('bl', '#0x111a54'),
    0x111a58: ('mov', 'r4, r0'),
    0x265dc: ('bl', '#0x2a2e8'),
    0x265e0: ('cmp', 'r0, #0'),
    0x265e4: ('beq', '#0x2664c'),
    0x265e8: ('bl', '#0x2b224'),
    0x2b224: ('ldr', 'r1, [pc, #-0x6cc]'),
    0x2b228: ('ldr', 'r0, [r1]'),
    0x265ec: ('subs', 'r0, r0, #1'),
    0x265f0: ('blo', '#0x2663c'),
    0x265f4: ('beq', '#0x26618'),
    0x265f8: ('adds', 'r0, r0, #7'),
    0x265fc: ('beq', '#0x2663c'),
    0x26600: ('subs', 'r0, r0, #3'),
    0x26604: ('blo', '#0x26650'),
    0x26608: ('beq', '#0x2663c'),
    0x2660c: ('cmp', 'r0, #2'),
    0x26610: ('bhi', '#0x26650'),
    0x26614: ('bhs', '#0x26628'),
    0x26618: ('bl', '#0xf13a4'),
    0x2661c: ('cmp', 'r0, #0xff'),
    0x26620: ('bl', '#0x3b56ac'),
    0x3b56ac: ('movne', 'r0, #1'),
    0x3b56b0: ('moveq', 'r0, #2'),
    0x26628: ('bl', '#0xf13a4'),
    0x26630: ('movne', 'r0, #3'),
    0x26634: ('moveq', 'r0, #5'),
    0x2663c: ('bl', '#0xf13a4'),
    0x26644: ('movne', 'r0, #4'),
    0x26648: ('moveq', 'r0, #6'),
    0x2664c: ('str', 'r0, [r4]'),
    0x14e210: ('bl', '#0x14e808'),
    0x148ba4: ('bl', '#0x14e8ac'),
    0x14de8c: ('bl', '#0x14e8ac'),
    0x14e1f0: ('bl', '#0x14e8ac'),
    0x203f4: ('ldr', 'r0, [pc, #0x3b8]'),
    0x203f8: ('bl', '#0x127248'),
    0x127250: ('ldr', 'r0, [pc, #0x98]'),
    0x127254: ('str', 'r0, [r4]'),
    0x150258: ('bl', '#0x150b84'),
}


def local_result(present, status, selector):
    """Model only the verified 0x265e0..0x26650 branches; None means no store."""
    if not present:
        return 0
    word = status & 0xffffffff
    after_sub = (word - 1) & 0xffffffff
    if word == 0:
        group = 'four_six'
    elif after_sub == 0:
        group = 'one_two'
    else:
        after_add = (after_sub + 7) & 0xffffffff
        if after_add == 0:
            group = 'four_six'
        elif after_add < 3:
            return None
        else:
            after_second_sub = after_add - 3
            if after_second_sub == 0:
                group = 'four_six'
            elif after_second_sub == 1:
                group = 'one_two'
            elif after_second_sub == 2:
                group = 'three_five'
            else:
                return None
    alt = selector == 0xff
    return {'one_two': (1, 2), 'three_five': (3, 5),
            'four_six': (4, 6)}[group][int(alt)]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    for addr in (0x14e69c, 0x14e814, 0x14e8b4):
        assert im.disasm(addr, addr+4)[0]['literal']['u32'] == f'0x{BASE:08x}'
    assert im.u32(0xc09c1c5c) == 1
    assert im.disasm(0x127250,0x127254)[0]['literal']['u32']=='0x0014de4c'
    assert im.disasm(0x203f4,0x203f8)[0]['literal']['u32']=='0xc140f52c'

    word_hits = []
    for name, blob in im.blobs.items():
        for i, (v,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
            if v == BASE:
                word_hits.append(im.span(BASES[name]+4*i,4))
    assert [(r['section'],r['vma']) for r in word_hits] == [('text', f'0x{LITERAL:08x}')]

    # All immediate PC-relative A32 LDRs addressing that exact literal word.
    refs=[]
    blob=im.blobs['text']
    for i, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        addr=BASES['text']+4*i
        if ((word>>26)&3)!=1 or ((word>>25)&1) or ((word>>16)&15)!=15:
            continue
        if ((word>>20)&1)!=1 or ((word>>24)&1)!=1:
            continue
        disp=word&0xfff
        target=addr+8+(disp if (word>>23)&1 else -disp)
        if target==LITERAL:
            refs.append(im.disasm(addr,addr+4)[0])
    expected_refs=(0x14e520,0x14e52c,0x14e548,0x14e55c,0x14e578,
                   0x14e61c,0x14e650,0x14e69c,0x14e6b4,0x14e6c8,
                   0x14e6dc,0x14e7a0,0x14e814,0x14e8b4)
    assert [int(x['vma'],16) for x in refs]==list(expected_refs)

    branches=im.branch_candidates([0x265b8,0x14e8ac,0x14e808])
    assert [x['vma'] for x in branches['0x000265b8']]==['0x0014e8c0']
    assert [x['vma'] for x in branches['0x0014e8ac']]==[
        '0x00148ba4','0x0014de8c','0x0014e1f0']
    assert [x['vma'] for x in branches['0x0014e808']]==['0x0014e210']

    sample_statuses=(0,1,2,-6,-5,-4,-3,-2,-1)
    samples=[{'status_signed':v,
              'selector_non_ff':local_result(True,v,0),
              'selector_ff':local_result(True,v,0xff)} for v in sample_statuses]
    assert [x['selector_non_ff'] for x in samples]==[4,1,None,4,None,None,4,1,3]
    assert [x['selector_ff'] for x in samples]==[6,2,None,6,None,None,6,2,5]
    assert local_result(False,1,0)==0

    result={
        'scope':'Exact base literal and immediate PC-relative LDR references; two proven C writers via the displayed paths. No whole-program pointer-alias or runtime reachability claim.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'saved_C':im.span(0xc09c1c5c,4),
        'exact_aligned_base_words':word_hits,
        'immediate_pc_relative_ldr_refs_to_base_literal':refs,
        'branch_candidates':branches,
        'bounded_branch_model_samples':samples,
        'anchors':anchors,
        'windows':{
            'clear_C':im.disasm(0x14e808,0x14e82c),
            'second_writer_call':im.disasm(0x14e8ac,0x14e8c8),
            'second_writer_body':im.disasm(0x265b8,0x26654),
            'pointer_preservation':im.disasm(0x111a54,0x111a64),
            'status_reader':im.disasm(0x2b224,0x2b230),
            'one_or_two_selector':im.disasm(0x3b56ac,0x3b56b8),
            'three_call_sites':im.disasm(0x148b84,0x148bb0)+im.disasm(0x14de70,0x14de94)+im.disasm(0x14e1e0,0x14e200),
            'gui_callback_registration':im.disasm(0x203e4,0x20400)+im.disasm(0x127248,0x12725c),
            'BLE_C_reader':im.disasm(0x150244,0x150284)+im.disasm(0x150b84,0x150b94)+im.disasm(0x14e69c,0x14e6a8),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; {len(refs)} PC-relative LDR refs; three direct callers of recompute')


if __name__=='__main__':
    main()
