#!/usr/bin/env python3
"""Read-only proof of the conditional 02 01 c0 54 FIFO/key equivalence."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x2f7ac0: ('push', '{r1, r4, lr}'),
    0x2f7ac4: ('mov', 'r4, r0'),
    0x2f7ac8: ('ldr', 'r0, [pc, #0x1c0]'),
    0x2f7acc: ('ldr', 'r1, [pc, #0x1c0]'),
    0x2f7ad0: ('and', 'r0, r0, r4'),
    0x2f7ad4: ('orr', 'r3, r0, r1'),
    0x2f7adc: ('and', 'r1, r4, #0x7f00'),
    0x2f7ae0: ('cmp', 'r1, #0x7f00'),
    0x2f7ae4: ('cmpne', 'r1, #0'),
    0x2f7af8: ('tst', 'r4, #0x7f00'),
    0x2f7b04: ('strne', 'r3, [r0, #0x320]'),
    0x2f7b18: ('bne', '#0x2f7b30'),
    0x2f7b1c: ('bl', '#0x2f6f28'),
    0x2f7b20: ('bl', '#0x2f6070'),
    0x2f6f28: ('str', 'r3, [sp]'),
    0x2f6f2c: ('ldrb', 'r3, [sp]'),
    0x2f6f30: ('ldrb', 'r2, [sp, #1]'),
    0x2f6f34: ('ldrb', 'r1, [sp, #2]'),
    0x2f6f38: ('ldrb', 'r0, [sp, #3]'),
    0x2f6100: ('ldrb', 'r5, [r4, #0x10e]'),
    0x2f6104: ('cmp', 'r5, #0x40'),
    0x2f610c: ('strblo', 'r1, [ip, #0xf]'),
    0x2f6110: ('strblo', 'r2, [ip, #0x10]'),
    0x2f6114: ('strblo', 'r3, [ip, #0x11]'),
    0x2f6118: ('strblo', 'r0, [ip, #0xe]'),
    0x2fbe04: ('ldr', 'r0, [r2, #0x320]'),
    0x2fbe4c: ('bl', '#0x2f7a9c'),
    0x2fbe54: ('str', 'r4, [r2, #0x320]'),
    0x2fbce0: ('push', '{r4, r5, lr}'),
    0x2fbcf8: ('mov', 'r4, #0'),
    0x2fbd0c: ('ldrb', 'r1, [r1, r0]'),
    0x2fbd10: ('add', 'pc, pc, r1, lsl #2'),
    0x2f7a9c: ('push', '{r0, lr}'),
    0x2f7aa0: ('and', 'r3, r0, #0xff'),
    0x2f7aa4: ('bl', '#0x2f6f40'),
    0x2f7aa8: ('ldrb', 'r0, [sp, #3]'),
    0x2f7aac: ('bl', '#0x2f6070'),
    0x25e98: ('push', '{r4, lr}'),
    0x25ea4: ('ldrb', 'ip, [r1, #5]'),
    0x25ea8: ('mov', 'r0, #0'),
    0x25eac: ('and', 'r3, ip, #0xc0'),
    0x25eb0: ('cmp', 'r3, #0xc0'),
    0x25eb4: ('beq', '#0x25eec'),
    0x25eb8: ('pop', '{r4, pc}'),
    0x25f2c: ('mov', 'r0, r5'),
    0x25f30: ('bl', '#0x25e98'),
    0x25f54: ('ldrb', 'r2, [r5, #4]'),
    0x25f58: ('ldrb', 'r1, [r4, #2]'),
    0x25f5c: ('cmp', 'r2, r1'),
    0x25f64: ('cmp', 'r0, #0'),
    0x25f68: ('orreq', 'r1, r1, #0x40'),
    0x25f6c: ('cmpeq', 'r2, r1'),
    0x25f70: ('ldrbeq', 'r1, [r5, #5]'),
    0x25f74: ('ldrbeq', 'r2, [r4, #3]'),
    0x25f78: ('cmpeq', 'r1, r2'),
    0x25f7c: ('beq', '#0x25f94'),
    0x25f28: ('bl', '#0xa3488'),
    0xa3498: ('ldrb', 'r0, [r4, #4]'),
    0xa34a0: ('tst', 'r0, #0x80'),
    0xa34a4: ('bne', '#0xa34e8'),
    0xa34e8: ('ldrb', 'r0, [r4, #5]'),
    0xa34ec: ('subs', 'r0, r0, #1'),
    0xa34f4: ('subs', 'r0, r0, #0x20'),
    0xa34fc: ('subs', 'r0, r0, #0x32'),
    0xa3500: ('subs', 'r0, r0, #1'),
    0xa3504: ('bls', '#0xa3524'),
    0xa3528: ('bl', '#0x126180'),
    0xa352c: ('bl', '#0xa3240'),
    0xa3530: ('bl', '#0x2fdd48'),
    0xa3538: ('beq', '#0xa366c'),
}

LITERALS = {
    0x2f7ac8: 0x80ff,
    0x2f7acc: 0x02014000,
    0x2f7b50: 0x85ca58,
    0x2f7fb8: 0x85ca58,
    0x25f10: 0xc09b08bc,
}

WINDOWS = {
    'candidate_callback': (0x2f7ac0, 0x2f7b30),
    'fifo_unpack': (0x2f6f28, 0x2f6f4c),
    'fifo_store': (0x2f6070, 0x2f612c),
    'delayed_read_and_clear': (0x2fbe04, 0x2fbe5c),
    'delayed_send': (0x2f7a9c, 0x2f7ac0),
    'delayed_switch': (0x2fbce0, 0x2fbd1c),
    'packet_normalizer': (0x25e98, 0x25ebc),
    'packet_dispatch': (0x25f24, 0x25f80),
    'packet_prehandler_54': (0xa3488, 0xa3540),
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
    for a,v in LITERALS.items():
        assert int(im.disasm(a,a+4)[0]['literal']['u32'],16)==v
    assert im.u32(0x85ca60)==0xffff
    assert im.u32(0x85ca64)==0x2f7ac0
    assert im.u32(0xc09b08bc)==0x54800102
    # The preceding report's exact-key path differs from this accepted
    # variant, whose third byte is 0xc0 rather than 0x80.
    for raw,route in ((0x8054,'immediate'),(0x8154,'staged')):
        word=(raw&0x80ff)|0x02014000
        assert word==0x0201c054
        assert (raw&0x7f00==0) == (route=='immediate')
    emitted=list((0x0201c054).to_bytes(4,'big'))
    key=list((0x54800102).to_bytes(4,'little'))
    assert emitted==[2,1,0xc0,0x54] and key==[2,1,0x80,0x54]
    assert emitted[:2]==key[:2] and emitted[2]==(key[2]|0x40) and emitted[3]==key[3]
    assert (emitted[3]&0xc0)!=0xc0  # 0x25e98 returns r0=0.
    assert (((0x54-1)-0x20)-0x32)-1==0  # 0xa3504 special branch.
    assert im.read(0x2fbd14+5,1)==b'\x3b'
    assert 0x2fbd18+4*0x3b==0x2fbe04
    occurrences=[]
    for name,blob in im.blobs.items():
        for off in range(0,len(blob)-3,4):
            if struct.unpack_from('<I',blob,off)[0]==0x2f7ac0:
                occurrences.append((name,BASES[name]+off))
    assert occurrences==[('rodata',0x85ca64)],occurrences
    direct=im.branch_candidates([0x2f7ac0,0x2f7a9c])
    assert direct['0x002f7ac0']==[]
    assert [x['vma'] for x in direct['0x002f7a9c']]==['0x002fbe4c']
    result={
        'scope':'Conditional 0x0201c054 variant emitted by 0x2f7ac0 and accepted by 0x25efc saved row 0x54800102. Callback input, live registration, FIFO/mailbox, GUI gates and device outcome unproven.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'anchors':anchors,
        'literals':{f'0x{a:08x}':f'0x{v:08x}' for a,v in LITERALS.items()},
        'saved_callback_pointer':im.span(0x85ca60,8),
        'saved_dispatch_key':im.span(0xc09b08bc,4),
        'emitted_fifo_bytes':emitted,
        'saved_key_bytes':key,
        'sufficient_raw_inputs':['0x8054 immediate','0x8154 staged'],
        'delayed_switch_index_5_offset':'0x3b',
        'prehandler_0x54_branch':'0xa3524; no direct packet store in shown branch, transitive helper effects unbounded',
        'direct_branch_candidates':direct,
        'callback_pointer_occurrences':[{'section':n,'vma':f'0x{a:08x}'} for n,a in occurrences],
        'windows':{name:im.disasm(a,b) for name,(a,b) in WINDOWS.items()},
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; variant {emitted} matches saved key under +0x40 dispatch rule')


if __name__=='__main__':
    main()
