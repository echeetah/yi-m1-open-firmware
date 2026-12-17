#!/usr/bin/env python3
"""Bound four indexed callbacks before the first +0x148 read in 3d7800."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x3d7804: ('ldr', 'r7, [pc, #0x738]'),
    0x3d7808: ('sub', 'sp, sp, r7'),
    0x3d780c: ('ldr', 'r7, [pc, #0x734]'),
    0x3d7824: ('bl', '#0x10a484'),
    0x3d7818: ('ldr', 'r2, [pc, #0x72c]'),
    0x3d7820: ('add', 'r2, r2, sp'),
    0x10a484: ('mov', 'r1, sp'),
    0x10a488: ('mov', 'r5, r0'),
    0x3d7830: ('blx', 'ip'),
    0x3d7838: ('add', 'r2, sp, #0x580'),
    0x3d7844: ('add', 'r1, sp, #1'),
    0x3d784c: ('blx', 'ip'),
    0x3d7850: ('ldr', 'r2, [pc, #0x6f8]'),
    0x3d7858: ('add', 'r2, r2, sp'),
    0x3d7864: ('add', 'r1, sp, #2'),
    0x3d786c: ('blx', 'ip'),
    0x3d7870: ('ldr', 'r2, [pc, #0x6dc]'),
    0x3d7878: ('add', 'r2, r2, sp'),
    0x3d787c: ('add', 'r1, sp, #3'),
    0x3d788c: ('blx', 'ip'),
    0x3d7890: ('ldr', 'r5, [pc, #-0x2f4]'),
    0x3d7898: ('ldr', 'r0, [r5, #0x6c]'),
    0x3d78a0: ('cmp', 'r0, #1'),
    0x3d78a4: ('bne', '#0x3d78f0'),
    0x3d78ac: ('bl', '#0x3dd268'),
    0x3d78b0: ('bl', '#0x4192f0'),
    0x3dde3c: ('mov', 'r0, #1'),
    0x3dde40: ('strb', 'r0, [r1]'),
    0x3dde44: ('ldr', 'r1, [pc, #0x380]'),
    0x3dde48: ('mov', 'r0, r2'),
    0x3dde4c: ('mov', 'r2, #0x120'),
    0x3dde50: ('b', '#0x191f00'),
    0x3df6ac: ('mov', 'r0, #1'),
    0x3df6b0: ('strb', 'r0, [r1]'),
    0x3df6b4: ('ldr', 'r1, [pc, #0x1dc]'),
    0x3df6b8: ('b', '#0x3dde48'),
    0x3dde54: ('mov', 'r0, #1'),
    0x3dde58: ('strb', 'r0, [r1]'),
    0x3dde5c: ('ldr', 'r1, [pc, #0x36c]'),
    0x3dde60: ('b', '#0x3dd624'),
    0x3df6bc: ('mov', 'r0, #1'),
    0x3df6c0: ('strb', 'r0, [r1]'),
    0x3df6c4: ('ldr', 'r1, [pc, #0x1d0]'),
    0x3df6c8: ('b', '#0x3dd624'),
    0x3dd624: ('mov', 'r0, r2'),
    0x3dd628: ('mov', 'r2, #8'),
    0x3dd62c: ('b', '#0x191f00'),
    0x3dde64: ('push', '{r4, r5, lr}'),
    0x3dde6c: ('ldr', 'r4, [pc, #0x360]'),
    0x3dde70: ('b', '#0x3dd678'),
    0x3df6cc: ('push', '{r4, r5, lr}'),
    0x3df6d4: ('ldr', 'r4, [pc, #0x1c4]'),
    0x3df6d8: ('b', '#0x3dd678'),
    0x3dde74: ('push', '{r4, r5, lr}'),
    0x3dde7c: ('ldr', 'r4, [pc, #0x354]'),
    0x3dde80: ('b', '#0x3dd678'),
    0x3df6dc: ('push', '{r4, r5, lr}'),
    0x3df6e4: ('ldr', 'r4, [pc, #0x1b8]'),
    0x3df6e8: ('b', '#0x3dd678'),
    0x3dd678: ('bl', '#0x3e07a8'),
    0x3dd67c: ('mov', 'r2, #0x24'),
    0x3dd680: ('bl', '#0x191f00'),
    0x3dd684: ('bl', '#0xe5208'),
    0x3dd688: ('mov', 'r2, #0x24'),
    0x3dd68c: ('pop', '{r4, r5, lr}'),
    0x3dd690: ('b', '#0x191f00'),
    0x3e07a8: ('strb', 'r0, [r1]'),
    0x3e07ac: ('mov', 'r1, r4'),
    0x3e07b0: ('mov', 'r5, r2'),
    0x3e07b4: ('mov', 'r0, r5'),
    0xe5208: ('mov', 'r1, r4'),
    0xe520c: ('mov', 'r0, r5'),
    0x419300: ('mov', 'r4, r0'),
    0x419320: ('bl', '#0x41d3e4'),
    0x419324: ('mov', 'r1, r4'),
    0x41932c: ('bl', '#0x41daec'),
    0x41d3e4: ('push', '{r4, r5, r6, lr}'),
    0x41d980: ('pop', '{r4, r5, r6, pc}'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert int(im.disasm(0x3d7804,0x3d7808)[0]['literal']['u32'],16)==0x6a8
    assert int(im.disasm(0x3d780c,0x3d7810)[0]['literal']['u32'],16)==0xc09e3724
    for address, value in ((0x3d7818,0x588),(0x3d7850,0x55c),
                           (0x3d7870,0x538)):
        assert int(im.disasm(address,address+4)[0]['literal']['u32'],16)==value
    callback_sources={
        0x3dde44:0xc09e7bac,0x3df6b4:0xc09e8f10,
        0x3dde5c:0xc09e38b8,0x3df6c4:0xc09e39c0,
        0x3dde6c:0xc15a3a40,0x3df6d4:0xc15a41a4,
        0x3dde7c:0xc15a3abc,0x3df6e4:0xc15a4220,
    }
    for address,value in callback_sources.items():
        assert int(im.disasm(address,address+4)[0]['literal']['u32'],16)==value
        assert value!=0xc146f728 and value%4==0
    matrix = []
    expected = [[0x3dde3c,0x3df6ac], [0x3dde54,0x3df6bc],
                [0x3dde64,0x3df6cc], [0x3dde74,0x3df6dc]]
    for slot, (offset, dest, size) in enumerate(((0,0x588,0x120),
                                                   (0x28,0x580,8),
                                                   (0x50,0x55c,0x24),
                                                   (0x78,0x538,0x24))):
        targets = [im.u32(0xc09e3724+offset+4*index) for index in (1,2)]
        assert targets == expected[slot]
        assert dest+size <= 0x6a8 and dest%4==0
        matrix.append({'slot': slot, 'table_offset':f'0x{offset:x}',
                       'dest_stack_offset':f'0x{dest:x}', 'copy_bytes':size,
                       'targets_index_1_2':[f'0x{x:08x}' for x in targets]})
    # Local 3d7800 body has no explicit stores into the input object before
    # the first field load. Its only nested calls are enumerated here.
    parent = im.disasm(0x3d7800,0x3d78ac)
    assert not [x for x in parent if x['mnemonic'].startswith(('str','stm'))]
    assert [x['vma'] for x in parent if x['mnemonic'] in ('bl','blx')] == [
        '0x003d7810','0x003d7814','0x003d7824','0x003d7830',
        '0x003d784c','0x003d786c','0x003d788c']
    # The bounded copy routine's memory stores have destination register r0.
    copy_rows = im.disasm(0x191e80,0x192078)
    copy_stores = [x for x in copy_rows if x['mnemonic'].startswith(('str','stm'))]
    assert len(copy_stores)==14
    assert all('[r0' in x['operands'] or x['operands'].startswith('r0!,')
               for x in copy_stores)
    # The intermediate memset does not write r4; the following converter
    # saves/restores it. Thus the input byte in r4 survives to 41932c on
    # normal return, provided the parent's four callbacks kept the field.
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.detail=True
    r4_writes=[]
    for a in range(0x18df70,0x18e000,4):
        ins=next(md.disasm(im.read(a,4),a),None)
        assert ins is not None
        if capstone.arm.ARM_REG_R4 in ins.regs_access()[1]:
            r4_writes.append(im.disasm(a,a+4)[0])
    assert not r4_writes
    assert im.u32(0x853ca4)==0x30000
    prior=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-object-byte-one-243-v2.json'
    evidence={
        'scope':'selected 355f44->3d7800 path through four saved-table callbacks and conditional 3d78ac->41932c; assumes table stable, normal copy routine, nonaliasing stack, no asynchronous writer',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256':sha(Path(__file__).read_bytes()),
        'predecessor_243_v2_sha256':sha(prior.read_bytes()),
        'anchors':anchors,
        'callback_matrix':matrix,
        'callback_source_literals':{f'0x{a:08x}':f'0x{v:08x}'
                                    for a,v in callback_sources.items()},
        'parent_direct_calls_before_field_read':[x for x in parent if x['mnemonic'] in ('bl','blx')],
        'copy_routine_store_rows':copy_stores,
        'memset_r4_writes':r4_writes,
        'conditional_gate_at_3d78a0':'[0x8786ec+0x6c]==1 required for 3d78ac and 41932c',
        'derived_if_callbacks_preserve_field':'3d78ac reads 1; 41932c calls 41daec(index=1); 41dc94 targets 0x30241eec',
        'limits':[
            'Callback destinations follow the saved .data table; runtime changes, indirect aliases and interrupts are not excluded.',
            'Memcpy store-base check is bounded to identified copy body and normal copy semantics. Stack/global nonaliasing is an explicit assumption.',
            'The branch to 3d78ac requires a separate runtime global value 1; reachability on the camera is unproved.',
            'The later 3d7970 route, other 3d7800 callers, persistent carrier and boot mode5 choice remain unresolved.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'slots':len(matrix),'copy_store_rows':len(copy_stores)}))


if __name__=='__main__':
    main()
