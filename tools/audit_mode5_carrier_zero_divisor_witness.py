#!/usr/bin/env python3
"""Read-only local witness for 423880 divisor zero inside 423098."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x4230a8: ('mov', 'r5, r0'),
    0x4230ac: ('mov', 'r3, r0'),
    0x4230b8: ('cmp', 'r3, #1'),
    0x4230bc: ('bne', '#0x42318c'),
    0x42318c: ('cmp', 'r5, #2'),
    0x423194: ('bne', '#0x423cc8'),
    0x423198: ('ldrh', 'r2, [r1, #2]'),
    0x42319c: ('movs', 'r5, r2'),
    0x4231a0: ('addmi', 'r5, r5, #0x168'),
    0x4231a4: ('ldrh', 'r6, [r1, #4]'),
    0x4231a8: ('add', 'r1, r6, r2'),
    0x4231ac: ('sub', 'r4, r1, #1'),
    0x4231b0: ('cmp', 'r4, #0x168'),
    0x4231b4: ('subge', 'r4, r4, #0x168'),
    0x4231b8: ('lsl', 'r1, r5, #0x10'),
    0x4231bc: ('mov', 'r0, #0x168'),
    0x4231c0: ('bl', '#0x18e8f0'),
    0x4231c4: ('mov', 'fp, r0'),
    0x4231c8: ('subs', 'r0, fp, #0xb6'),
    0x4231cc: ('mov', 'sb, r0'),
    0x4231d0: ('addmi', 'sb, r0, #0x10000'),
    0x4231d4: ('ldr', 'r1, [pc, #0xdf8]'),
    0x4231d8: ('cmp', 'r4, r1'),
    0x4231dc: ('ldreq', 'r0, [pc, #0xdf4]'),
    0x4231e0: ('lslne', 'r1, r4, #0x10'),
    0x4231e4: ('addne', 'r1, r1, #0x10000'),
    0x4231e8: ('movne', 'r0, #0x168'),
    0x4231ec: ('blne', '#0x18e8f0'),
    0x4231f0: ('mov', 'r8, r0'),
    0x4231f4: ('add', 'r0, r0, #0xb6'),
    0x4231f8: ('str', 'r0, [sp, #0x14]'),
    0x4231fc: ('cmp', 'r0, #0x10000'),
    0x423204: ('strge', 'r0, [sp, #0x14]'),
    0x423208: ('cmp', 'r6, #0x168'),
    0x42320c: ('bne', '#0x423260'),
    0x423260: ('mov', 'r0, sb'),
    0x423264: ('cmp', 'r0, fp'),
    0x423268: ('movlt', 'r0, r8'),
    0x42326c: ('cmplt', 'fp, r0'),
    0x42327c: ('bge', '#0x423550'),
    0x423550: ('mov', 'r0, sb'),
    0x423554: ('cmp', 'r0, fp'),
    0x42356c: ('ble', '#0x423844'),
    0x423844: ('mov', 'r0, sb'),
    0x423848: ('cmp', 'r0, fp'),
    0x42384c: ('movlt', 'r0, r8'),
    0x423850: ('cmplt', 'r0, fp'),
    0x423854: ('movlt', 'r1, r0'),
    0x423858: ('ldrlt', 'r0, [sp, #0x14]'),
    0x42385c: ('cmplt', 'r1, r0'),
    0x423860: ('bge', '#0x4239fc'),
    0x423864: ('mov', 'r1, r4'),
    0x423868: ('mov', 'r0, #6'),
    0x42386c: ('bl', '#0x18e8f0'),
    0x423870: ('rsb', 'r2, r0, r0, lsl #2'),
    0x423874: ('lsl', 'r1, r2, #2'),
    0x42387c: ('sub', 'r0, r6, #1'),
    0x423880: ('bl', '#0x18e8f0'),
    0x18e900: ('movs', 'r2, r0'),
    0x18e904: ('beq', '#0xf6ac'),
    0xf6ac: ('str', 'lr, [sp, #-4]!'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists(): raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors=[]
    for a, expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert im.u32(0x423fd4)==0x167
    assert im.u32(0x423fd8)==0xffff
    # All three earlier divisions on this route have nonzero divisors, and
    # their arithmetic body leaves the caller's persistent registers intact.
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
    md.detail=True
    saved={capstone.arm.ARM_REG_R4,capstone.arm.ARM_REG_R5,
           capstone.arm.ARM_REG_R6,capstone.arm.ARM_REG_R7,
           capstone.arm.ARM_REG_R8,capstone.arm.ARM_REG_SB,
           capstone.arm.ARM_REG_FP}
    for a in range(0x18e8f0,0x18e9cc,4):
        instruction=next(md.disasm(im.read(a,4),a),None)
        assert instruction is not None,hex(a)
        assert not saved.intersection(instruction.regs_access()[1]),hex(a)
        assert not instruction.mnemonic.startswith(('str','stm')),hex(a)
    selected=((0x4230a8,0x4230c0),(0x42318c,0x423210),
              (0x423260,0x423280),(0x423550,0x423570),
              (0x423844,0x423884))
    r6_writers=[]
    for start,end in selected:
        for a in range(start,end,4):
            instruction=next(md.disasm(im.read(a,4),a),None)
            assert instruction is not None,hex(a)
            if capstone.arm.ARM_REG_R6 in instruction.regs_access()[1]:
                r6_writers.append(a)
    assert r6_writers==[0x4231a4]
    # A locally coherent input to 423098, not a boot/runtime observation.
    selector=2
    field2=360
    field4=1
    assert selector!=1 and selector==2
    r5=field2
    r6=field4
    r4=r6+field2-1
    if r4>=360:r4-=360
    fp=(r5<<16)//360
    sb=fp-182
    if sb<0:sb+=65536
    assert r4!=im.u32(0x423fd4)
    r8=((r4<<16)+65536)//360
    sp14=r8+182
    if sp14>=65536:sp14-=65536
    assert (r4,fp,sb,r8,sp14)==(0,65536,65354,182,364)
    # 423260: sb<fp then fp<r8 is false; GE branches to 423550.
    assert sb<fp and not (fp<r8)
    # 423550: sb>fp is false; LE branches to 423844.
    assert not (sb>fp)
    # 423844: all three LT comparisons hold; BGE at 423860 is not taken.
    assert sb<fp and r8<fp and r8<sp14
    q=r4//6
    divisor=r6-1
    assert q==0 and divisor==0
    prior=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-sixth-loop-guard-248-v1.json'
    evidence=dict(
        scope='local exact A32 path inside 423098 only, selected input not proven reachable from 355f44 or boot',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        predecessor_248_sha256=sha(prior.read_bytes()),
        anchors=anchors,
        entry=dict(selector=selector,halfword_at_r1_plus_2=field2,
                   halfword_at_r1_plus_4=field4),
        derived=dict(r4=r4,fp=fp,sb=sb,r8=r8,stack_plus_0x14=sp14,
                     quotient_at_42386c=q,divisor_at_423880=divisor),
        path=['4230bc->42318c','42320c->423260',
              '42327c->423550','42356c->423844',
              '423860 fall-through','423880->18e8f0->f6ac'],
        limits=[
            'This is a static local witness, not a proven parent input or camera-reachable path.',
            'Transitive effects of f6ac nested calls 367c and 1f2c8 remain open.',
            'This does not bound N=[sp+0x20], the 33 indexed stores, or full 3e669c.',
            'No firmware or camera code was executed.',
        ],
    )
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'local_zero_divisor':True,
                      'parent_reachability':'unproven'}))


if __name__=='__main__':main()
