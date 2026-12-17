#!/usr/bin/env python3
"""Bounded first-field audit of the five stack-sourced 0x2f5b0c call-sites."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS={
    0xa8554:('mov','r0, #0xf'),
    0xa8558:('strb','r0, [sp, #0x102]'),
    0xa855c:('mov','r0, #4'),
    0xa8560:('strb','r0, [sp, #0x103]'),
    0xa857c:('add','r0, sp, #0x100'),
    0xa8580:('bl','#0x2f5b0c'),
    0x109fbc:('ldr','r0, [pc, #0x3e4]'),
    0x109fc0:('bl','#0x3b4590'),
    0x109fc4:('bl','#0xaa6ec'),
    0x109fdc:('mov','r0, sp'),
    0x109fe0:('bl','#0x2f5b0c'),
    0x3b4590:('str','r0, [sp]'),
    0x10a050:('mov','r5, #0'),
    0x10a054:('strh','r5, [sp, #0x20]'),
    0x10a058:('bl','#0x10a4cc'),
    0x10a05c:('strb','r0, [sp, #0x22]'),
    0x10a060:('and','r0, r4, #0xf'),
    0x10a064:('strb','r0, [sp, #0x23]'),
    0x10a12c:('add','r0, sp, #0x20'),
    0x10a130:('bl','#0xaa6ec'),
    0x10a154:('add','r0, sp, #0x20'),
    0x10a158:('bl','#0x2f5b0c'),
    0x10a1b4:('add','r0, sp, #0x20'),
    0x10a1b8:('bl','#0x2f5b0c'),
    0x10a1e8:('strbeq','r0, [sp, #0x22]'),
    0x10a200:('mov','r0, #0xf'),
    0x10a204:('strb','r0, [sp, #0x22]'),
    0x10a23c:('add','r0, sp, #0x20'),
    0x10a240:('bl','#0xaa6ec'),
    0x10a25c:('add','r0, sp, #0x20'),
    0x10a260:('bl','#0x2f5b0c'),
    0x10a4cc:('mov','r4, r0'),
    0x10a4d0:('mov','r0, #7'),
    0xaa6f0:('bl','#0x30d91c'),
    0xaa6f8:('ldrb','r0, [r5, #2]'),
    0xaa700:('subs','r0, r0, #5'),
    0xaa704:('cmpne','r0, #3'),
    0xaa708:('bne','#0xaa718'),
    0xaa70c:('mov','r0, r5'),
    0xaa710:('bl','#0xaa678'),
    0xaa724:('ldrb','r0, [r5, #2]'),
    0x30d91c:('movs','r5, r0'),
    0x109e7c:('mov','r0, r4'),
    0x109e80:('bl','#0x2f5b0c'),
    0xa3ff8:('cmp','r4, #0'),
    0xa4000:('beq','#0xa408c'),
    0xa4004:('cmp','r0, #0x7f'),
    0xa4008:('blo','#0xa4020'),
    0xa401c:('mov','r0, #0x7e'),
    0xa4020:('mov','r1, #0xa'),
    0xa4024:('strb','r1, [r4, #2]'),
    0xa4028:('mov','r1, #0'),
    0xa402c:('strb','r1, [r4, #3]'),
    0xa4030:('strb','r6, [r4, #5]'),
    0xa4034:('strb','r0, [r4, #4]'),
    0xa4038:('mov','r0, r4'),
    0xa403c:('bl','#0x109e5c'),
}

WINDOWS={
    'fixed_0f04':(0xa852c,0xa8584),
    'fixed_030a':(0x109fb4,0x109fe4),
    'stack_entry':(0x10a048,0x10a080),
    'first_two_calls':(0x10a124,0x10a1c4),
    'third_call':(0x10a1dc,0x10a26c),
    'helper_reads':(0xaa6ec,0xaa760),
    'wrapper_forward':(0x109e5c,0x109e90),
    'generic_index_a0_wrong_argument':(0xa3ff4,0xa4040),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    rows=[]
    for a,expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        rows.append(row)
    assert im.disasm(0x109fbc,0x109fc0)[0]['literal']['u32']=='0x0a030000'
    # Every checked byte2 is incompatible with index 0xa0 under
    # ((byte2 << 4) | byte3) & 0xff; no byte3 can clear an OR bit.
    for first in (0x03,0x07,0x0f):
        assert all((((first<<4)|second)&0xff)!=0xa0 for second in range(256))
    assert all(value!=0x80 for value in range(0x7f))
    result={
        'scope':'Five direct stack-sourced callers of 0x2f5b0c; local byte2 derivation and helper read-only path. Other indirect callers, transitive aliases, and live source values excluded.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'anchors':rows,
        'checked_callers':[
            {'call':'0x000a8580','source_plus_2':'0x0f','source_plus_3':'0x04'},
            {'call':'0x00109fe0','source_plus_2':'0x03','source_plus_3':'0x0a'},
            {'call':'0x0010a158','source_plus_2':'0x07','source_plus_3':'r4&0x0f'},
            {'call':'0x0010a1b8','source_plus_2':'0x07','source_plus_3':'r4&0x0f'},
            {'call':'0x0010a260','source_plus_2':'0x0f','source_plus_3':'0x04 or runtime r5'},
        ],
        'target_record_index':'0xa0',
        'candidate_direct_caller_left':'0x00109e80',
        'generic_index_a0_control':{'call':'0x000a403c',
            'source_plus_2_to_plus_3':'0a 00',
            'source_plus_4':'r0<0x7f on direct branch, else fixed 0x7e; never 0x80',
            'conclusion':'record 0xa0 possible, callback argument 0x8054 excluded locally'},
        'windows':{name:im.disasm(a,b) for name,(a,b) in WINDOWS.items()},
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} anchors; five stack caller byte2 values exclude index 0xa0')


if __name__=='__main__':main()
