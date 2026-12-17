#!/usr/bin/env python3
"""Read-only exact-pointer and direct-branch census for switch 2f6b60(0x29)."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = [
    (0x2f6b60,'push','{r1, r4, r8, lr}'),
    (0x2f6b68,'bl','#0x309e70'),
    (0x309e70,'mov','r2, #0'),
    (0x309e74,'str','r2, [sp]'),
    (0x309e78,'mov','pc, lr'),
    (0x2f6b70,'ldr','ip, [pc, #0x39c]'),
    (0x2f6b88,'add','r8, pc, #4'),
    (0x2f6b8c,'ldrb','r8, [r8, r0]'),
    (0x2f6b90,'add','pc, pc, r8, lsl #2'),
    (0x2f6c8c,'cmp','r1, #0'),
    (0x2f6c90,'addeq','r2, ip, #0x90'),
    (0x2f6c98,'addne','r2, ip, #0x50'),
    (0x2f6d68,'strne','r2, [sp]'),
    (0x2f6d94,'ldrbne','r0, [sp, #3]'),
    (0x2f6d98,'ldrbne','r3, [sp]'),
    (0x2f6d9c,'ldrbne','r2, [sp, #1]'),
    (0x2f6da0,'ldrbne','r1, [sp, #2]'),
    (0x2f6da8,'blne','#0x2f6070'),
]


def occurrences(im, value):
    pat=struct.pack('<I',value)
    out={}
    for name,blob in im.blobs.items():
        hits=[];start=0
        while True:
            off=blob.find(pat,start)
            if off<0:break
            hits.append(dict(vma=f'0x{BASES[name]+off:08x}',
                             aligned=off%4==0,decoded_file_offset=f'0x{off:08x}'))
            start=off+1
        out[name]=hits
    return out


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for pc,mnemonic,operands in ANCHORS:
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),(hex(pc),row)
        anchors.append(row)
    assert im.disasm(0x2f6b70,0x2f6b74)[0]['literal']['u32']=='0x02018004'
    switch_byte=im.read(0x2f6b94+0x29,1)[0]
    assert switch_byte==0x3d
    selected_pc=0x2f6b90+8+switch_byte*4
    assert selected_pc==0x2f6c8c
    assert 0x02018004+0x50==0x02018054
    target=occurrences(im,0x2f6b60)
    positive=occurrences(im,0x2f7ac0)
    assert not any(target.values())
    assert [h['vma'] for h in positive['rodata']]==['0x0085ca64']
    direct=im.branch_candidates([0x2f6b60])['0x002f6b60']
    assert len(direct)==17
    result=dict(
        scope='Exact little-endian absolute-pointer occurrences in three SHA-verified sections and 17 aligned direct A32 branch encodings; no computed-pointer or indirect-call exclusion.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        section_lengths={name:len(blob) for name,blob in im.blobs.items()},
        target_word='0x002f6b60',exact_target_pointer_hits=target,
        positive_control_word='0x002f7ac0',positive_control_hits=positive,
        direct_callers=direct,
        switch_0x29=dict(table_byte=f'0x{switch_byte:02x}',selected_pc=f'0x{selected_pc:08x}',
                         nonzero_r1_word='0x02018054',zero_r1_word='0x02018094'),
        windows={
            'switch_entry':im.disasm(0x2f6b60,0x2f6b94),
            'selected_case':im.disasm(0x2f6c8c,0x2f6ca0),
            'fifo_call':im.disasm(0x2f6d68,0x2f6db4),
            'helper':im.disasm(0x309e70,0x309e7c),
        },
        limitations=[
            'A computed address, relative-offset table, runtime-created pointer or indirect entry into the function is not excluded.',
            'The 17 direct callers were argument-classified in the prior thirtieth-pass report, not re-proved by this pointer census.',
            'No runtime call to switch 0x29 or availability via button, HTTP or BLE is established.',
        ],
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('switch 2f6b60: zero exact pointers, 17 direct branches; 2f7ac0 pointer positive control found')


if __name__=='__main__':main()
