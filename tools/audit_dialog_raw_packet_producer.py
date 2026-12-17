#!/usr/bin/env python3
"""Trace the shared writer of button-object bytes 2..7 and selected callers."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS={
    0x2f5b0c:('push','{r1, r2, r4, r5, lr}'),
    0x2f5b18:('bl','#0x28e08'),
    0x2f5b20:('bl','#0x2fd92c'),
    0x2f5b24:('ldrb','r0, [r4, #2]'),
    0x2f5b28:('strb','r0, [r1, #2]'),
    0x2f5b2c:('ldrb','r0, [r4, #3]'),
    0x2f5b30:('strb','r0, [r1, #3]'),
    0x2f5b34:('ldrb','r0, [r4, #4]'),
    0x2f5b38:('strb','r0, [r1, #4]'),
    0x2f5b3c:('ldrb','r0, [r4, #5]'),
    0x2f5b40:('strb','r0, [r1, #5]'),
    0x2f5b54:('ldr','r1, [pc, #0xb2c]'),
    0x2f5b58:('bl','#0x395ea8'),
    0x2f5b5c:('bl','#0x19580c'),
    0x28e08:('str','lr, [sp, #-4]!'),
    0x28e0c:('bl','#0x2fd8a0'),
    0x2fd8a0:('mov','r4, r0'),
    0x2fd92c:('ldr','r0, [pc, #-0xe0]'),
    0x2fd930:('ldr','r1, [r0]'),
    0x395ea8:('ldr','r0, [r1]'),
    0x395eac:('mov','r1, #1'),
    0x195810:('mov','r5, r1'),
    0x19584c:('orrne','r0, r0, r5'),
    0x195850:('strne','r0, [r4, #0x14]'),
    0x2f6a6c:('add','r3, sp, #4'),
    0x2f6a70:('ldr','r1, [pc, #0x498]'),
    0x2f6a74:('ldr','r4, [pc, #-0x3f4]'),
    0x2f6a7c:('bl','#0xee9b4'),
    0x2f6a80:('bl','#0x1959d4'),
    0x28ed4:('ldr','r0, [sp, #4]'),
    0x28ed8:('tst','r0, #1'),
    0x2f6aa0:('beq','#0x2f6ab4'),
    0x2f6ab0:('bl','#0x2f70e4'),
    0xa3254:('mov','r4, r2'),
    0xa3268:('subs','r2, r2, #2'),
    0xa3270:('beq','#0xa32d8'),
    0xa32dc:('lsl','sl, r1, #0x18'),
    0xa32f0:('strhlo','r7, [sp]'),
    0xa32f4:('strblo','r4, [sp, #3]'),
    0xa32f8:('asr','sl, sl, #0x10'),
    0xa32fc:('strblo','sl, [sp, #4]'),
    0xa3300:('movlo','r0, #0xd'),
    0xa3304:('strblo','r0, [sp, #2]'),
    0xa3308:('lsrlo','r0, sl, #8'),
    0xa330c:('strblo','r0, [sp, #5]'),
    0xa3310:('movlo','r0, sp'),
    0xa3314:('bllo','#0x109e5c'),
    0x109e7c:('mov','r0, r4'),
    0x109e80:('bl','#0x2f5b0c'),
    0xa8550:('mvn','r2, #0'),
    0xa8554:('mov','r0, #0xf'),
    0xa8558:('strb','r0, [sp, #0x102]'),
    0xa855c:('mov','r0, #4'),
    0xa8560:('strb','r0, [sp, #0x103]'),
}

WINDOWS={
    'writer':(0x2f5b0c,0x2f5b60),
    'writer_arg_helpers':(0x28e08,0x28e18),
    'object_pointer':(0x2fd92c,0x2fd938),
    'event_bit_helper':(0x395ea8,0x395eb4),
    'event_set':(0x19580c,0x19585c),
    'consumer_wait':(0x2f6a6c,0x2f6ab4),
    'prehandler_message':(0xa32d8,0xa3318),
    'generic_wrapper':(0x109e5c,0x109e90),
    'fixed_nonmatch':(0xa852c,0xa8584),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for a,expected in ANCHORS.items():
        r=im.disasm(a,a+4)[0]
        assert (r['mnemonic'],r['operands'])==expected,r
        anchors.append(r)
    assert im.disasm(0x2f5b54,0x2f5b58)[0]['literal']['u32']=='0xc140e604'
    assert im.disasm(0x2f6a74,0x2f6a78)[0]['literal']['u32']=='0xc140e604'
    assert im.disasm(0x2fd92c,0x2fd930)[0]['literal']['u32']=='0xc14616d4'
    assert im.disasm(0x2f6a70,0x2f6a74)[0]['literal']['u32']=='0x0000015f'
    callers=im.branch_candidates([0x2f5b0c,0x109e5c])
    writer_callers=[int(x['vma'],16) for x in callers['0x002f5b0c']]
    assert writer_callers==[0xa8580,0x109e80,0x109fe0,0x10a158,0x10a1b8,0x10a260]
    assert 0xa3314 in [int(x['vma'],16) for x in callers['0x00109e5c']]
    # For 0xa3240(3,0,7), r4=7 and r1=0: last six explicit stores
    # overwrite the local packet prefix after template initialization.
    assert bytes((2,0,0xd,7,0,0)).hex()=='02000d070000'
    result={
        'scope':'Direct writer 0x2f5b0c, six direct A32 callers, shared event-handle/bit route, and the 0xa3240(3,0,7) negative control. No exhaustive alias or external-origin proof.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'anchors':anchors,
        'direct_writer_callers':[f'0x{a:08x}' for a in writer_callers],
        'direct_generic_wrapper_caller_count':len(callers['0x00109e5c']),
        'prehandler_subtype3_packet_first_six_bytes':'02 00 0d 07 00 00',
        'prehandler_subtype3_field_bytes_plus_2_to_plus_5':'0d 07 00 00',
        'windows':{name:im.disasm(a,b) for name,(a,b) in WINDOWS.items()},
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; {len(writer_callers)} writer callers; prehandler subtype3 nonmatch')


if __name__=='__main__':main()
