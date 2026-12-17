#!/usr/bin/env python3
"""Bound the c0 54 prehandler and nearby saved indirect-callback table."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


CALLBACKS=(0x2f7ac0,0x2f7b34,0x2f7fac,0x2f8168,0x2f8488)
ANCHORS={
    0x25f28:('bl','#0xa3488'),
    0x25f2c:('mov','r0, r5'),
    0x25f30:('bl','#0x25e98'),
    0xa3488:('push','{r0, r4, r5, lr}'),
    0xa348c:('movs','r4, r0'),
    0xa3490:('bl','#0x3fd808'),
    0xa3494:('popeq','{r0, r4, r5, pc}'),
    0xa3498:('ldrb','r0, [r4, #4]'),
    0xa34a0:('tst','r0, #0x80'),
    0xa34a4:('bne','#0xa34e8'),
    0x3fd808:('mov','r0, #0'),
    0x3fd80c:('str','r0, [sp]'),
    0xa34e8:('ldrb','r0, [r4, #5]'),
    0xa34ec:('subs','r0, r0, #1'),
    0xa34f4:('subs','r0, r0, #0x20'),
    0xa34fc:('subs','r0, r0, #0x32'),
    0xa3500:('subs','r0, r0, #1'),
    0xa3504:('bls','#0xa3524'),
    0xa3524:('mov','r2, #7'),
    0xa3528:('bl','#0x126180'),
    0xa352c:('bl','#0xa3240'),
    0xa3530:('bl','#0x2fdd48'),
    0xa3534:('moveq','r1, #0'),
    0xa3538:('beq','#0xa366c'),
    0xa353c:('pop','{r0, r4, r5, pc}'),
    0x126180:('mov','r1, #0'),
    0x126184:('mov','r0, #2'),
    0x126188:('mov','pc, lr'),
    0xa3240:('push','{r4, r5, r6, r7, sl, lr}'),
    0xa3248:('ldr','r5, [pc, #0x4b4]'),
    0xa3254:('mov','r4, r2'),
    0xa3268:('subs','r2, r2, #2'),
    0xa326c:('blo','#0xa3324'),
    0xa3270:('beq','#0xa32d8'),
    0xa32d8:('mov','r2, #0x1c'),
    0xa3310:('movlo','r0, sp'),
    0xa3314:('bllo','#0x109e5c'),
    0xa3324:('bl','#0x163aa0'),
    0xa3328:('mvnne','r0, #0'),
    0xa332c:('moveq','r0, #0'),
    0x163aa0:('ldr','r0, [r5]'),
    0x163aa4:('cmp','r0, #1'),
    0x2fdd48:('cmp','r0, #0'),
    0x2fdd4c:('moveq','r0, #3'),
    0xa366c:('mov','r2, #7'),
    0xa3670:('bl','#0xa3240'),
    0xa3674:('pop','{r0, r4, r5, pc}'),
    0x2f7b50:('ldr','r1, [pc, #0x14c]'),
    0x2f7fb8:('ldr','r2, [pc, #-0x31c]'),
    0x2f8188:('ldr','r1, [pc, #-0x4ec]'),
    0x2f82cc:('ldr','r1, [pc, #-0x630]'),
}

WINDOWS={
    'caller_and_restore':(0x25f24,0x25f38),
    'prehandler_entry':(0xa3488,0xa34ac),
    'prehandler_54':(0xa34e8,0xa3540),
    'prehandler_second_call':(0xa3668,0xa3678),
    'saved_pointer_zero':(0x3fd808,0x3fd814),
    'constant_arguments':(0x126180,0x12618c),
    'helper_selected_paths':(0xa3240,0xa3280),
    'helper_second_path':(0xa32d8,0xa3338),
    'helper_global_test':(0x163aa0,0x163aac),
    'post_helper_flag':(0x2fdd48,0x2fdd54),
}


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    rows=[]
    for a,expect in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expect,row
        rows.append(row)
    assert int(im.disasm(0xa3248,0xa324c)[0]['literal']['u32'],16)==0xc151041c
    assert (0x54-1-0x20-0x32-1)==0
    assert (2-1-2)<0 and (3-1-2)==0
    # These are five adjacent saved descriptors, not proof of registration.
    descriptors=[]
    for i,callback in enumerate(CALLBACKS):
        a=0x85ca60+0x18*i
        words=[im.u32(a+4*j) for j in range(6)]
        assert words[:5]==[0xffff,callback,0,0,0],(i,words)
        assert words[5]==(0x2f6fc0 if i<4 else 0),(i,words)
        descriptors.append({'index':i,'span':im.span(a,0x18),
                            'callback':f'0x{callback:08x}',
                            'tail_callback':f'0x{words[5]:08x}'})
    occurrences=[]
    for name,blob in im.blobs.items():
        for off in range(0,len(blob)-3,4):
            value=struct.unpack_from('<I',blob,off)[0]
            if value in CALLBACKS:
                occurrences.append({'section':name,
                                    'vma':f'0x{BASES[name]+off:08x}',
                                    'callback':f'0x{value:08x}'})
    assert [(x['section'],int(x['vma'],16),int(x['callback'],16)) for x in occurrences]==[
        ('rodata',0x85ca60+0x18*i+4,callback)
        for i,callback in enumerate(CALLBACKS)]
    branches=im.branch_candidates(CALLBACKS)
    assert all(not rows for rows in branches.values())
    base_occ=[]
    needle=(0x85ca58).to_bytes(4,'little')
    for name,blob in im.blobs.items():
        start=0
        while True:
            off=blob.find(needle,start)
            if off<0:break
            base_occ.append((name,BASES[name]+off))
            start=off+1
    assert base_occ==[('text',0x2f7ca4)],base_occ
    literal_refs=[]
    for a in range(0x2f7ca4-0x1008,0x2f7ca4+0xff8,4):
        try:row=im.disasm(a,a+4)[0]
        except ValueError:continue
        if row.get('literal',{}).get('vma')=='0x002f7ca4':literal_refs.append(row)
    assert [int(r['vma'],16) for r in literal_refs]==[
        0x2f7b50,0x2f7fb8,0x2f8188,0x2f82cc]
    result={
        'scope':'Local 0xa3488 path for packet bytes c0 54 and aligned five-record callback table. Not a complete transitive side-effect or live registration proof.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'anchors':rows,
        'descriptors':descriptors,
        'callback_pointer_occurrences':occurrences,
        'direct_branches_to_handlers':branches,
        'table_base_occurrences':[{'section':n,'vma':f'0x{a:08x}'} for n,a in base_occ],
        'table_base_literal_references':literal_refs,
        'windows':{name:im.disasm(a,b) for name,(a,b) in WINDOWS.items()},
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} anchors; 5 saved callbacks; 4 base references')


if __name__=='__main__':main()
