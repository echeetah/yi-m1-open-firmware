#!/usr/bin/env python3
"""Bound the second 3d7800 branch and a short object-reader path in 3e669c."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


ANCHORS={
    0x3ffe54:('mov','r6, r0'),
    0x3d78a4:('bne','#0x3d78f0'),
    0x3d78f0:('ldrb','r0, [sp]'),
    0x3d78f8:('bl','#0x41d3e4'),
    0x3d790c:('bl','#0x22ef90'),
    0x3d791c:('bl','#0x22f3e8'),
    0x3d792c:('bl','#0x423098'),
    0x3d7940:('bl','#0x41e00c'),
    0x3d7954:('bl','#0x424104'),
    0x3d7958:('cmp','r6, #0x17'),
    0x3d795c:('movne','r2, r4'),
    0x3d7960:('addne','r1, sp, #4'),
    0x3d7964:('movne','r0, r6'),
    0x3d7968:('blne','#0x3e669c'),
    0x3d796c:('bl','#0x3d5d40'),
    0x3d7970:('bl','#0x41daec'),
    0x3e669c:('push','{r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x3e66a0:('sub','sp, sp, #0x14'),
    0x3e66a4:('mov','r7, r1'),
    0x3e66ac:('ldr','r8, [r2, #0x44]'),
    0x3e66b4:('subs','r0, r8, #0x18'),
    0x3e66b8:('subsne','r0, r0, #0xe'),
    0x3e66bc:('beq','#0x3e66d8'),
    0x3e66c0:('cmp','r0, #1'),
    0x3e66d4:('b','#0x3e68bc'),
    0x3e68bc:('ldr','r0, [sp, #0x14]'),
    0x3e68c0:('ldr','r0, [r0, #0x13c]'),
    0x3e68c4:('bl','#0x3e6fa4'),
    0x3e68d4:('addls','r0, r7, #0x148'),
    0x3e68d8:('stmls','r0, {r1, r2, r3}'),
    0x3e68ec:('addeq','r0, r7, #0x148'),
    0x3e68f0:('stmeq','r0, {r1, r2, r3}'),
    0x3e68f4:('ldr','r2, [sp, #0x14]'),
    0x3e68f8:('ldr','r0, [r2, #0x10]'),
    0x3e68fc:('cmp','r0, #5'),
    0x3e6900:('bne','#0x3e6a70'),
    0x3e6a70:('b','#0x34b2c8'),
    0x34b2c8:('add','sp, sp, #0x14'),
    0x34b2cc:('pop','{r2, r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    0x3e6fa4:('subs','r0, r0, #1'),
    0x3e6fa8:('cmp','r0, #1'),
    0x3e6fac:('mov','pc, lr'),
}


def main():
    out=Path(sys.argv[1])
    if out.exists(): raise SystemExit('refusing to replace evidence')
    im=Image(); anchors=[]
    for a,expected in ANCHORS.items():
        row=im.disasm(a,a+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    prefix=im.disasm(0x3d78f0,0x3d7974)
    calls=[x for x in prefix if x['mnemonic'].startswith('bl')]
    assert [x['vma'] for x in calls]==[
        '0x003d78f8','0x003d790c','0x003d791c','0x003d792c',
        '0x003d7940','0x003d7954','0x003d7968',
        '0x003d796c','0x003d7970']
    # The parent does not itself overwrite r6 from entry to the second call.
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM);md.detail=True
    r6_writes=[]
    for a in range(0x3d7800,0x3d7970,4):
        ins=next(md.disasm(im.read(a,4),a),None)
        assert ins is not None,hex(a)
        if capstone.arm.ARM_REG_R6 in ins.regs_access()[1]:
            r6_writes.append(im.disasm(a,a+4)[0])
    assert not r6_writes
    # Witness r8=0 reaches 3e68bc, and an object word +0x10 other than 5
    # exits at 3e6a70. The only nested call in this slice is read-only
    # arithmetic 3e6fa4, and its conditional stores use r7=output stack+4.
    assert ((0-0x18-0xe)&0xffffffff)!=1
    short_stores=[x for x in im.disasm(0x3e68bc,0x3e6904)
                  if x['mnemonic'].startswith(('str','stm'))]
    assert [x['vma'] for x in short_stores]==['0x003e68d8','0x003e68f0']
    helper=im.disasm(0x3e6fa4,0x3e6fb0)
    assert not [x for x in helper if x['mnemonic'].startswith(('str','stm','bl'))]
    prior=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-callback-prefix-244-v2.json'
    evidence={
      'scope':'selected 355f44 input and second branch 3d78f0; short 3e669c witness only, not full transitive preservation to 3d7970',
      'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
      'auditor_sha256':sha(Path(__file__).read_bytes()),
      'predecessor_244_v2_sha256':sha(prior.read_bytes()),
      'anchors':anchors,
      'second_branch_calls':calls,
      'parent_r6_writes_to_3d7970':r6_writes,
      'short_3e669c_stores':short_stores,
      'coherent_witness':{
        'entry_r6':1,'first_gate_word_0x878758':'not 1',
        'object_word_plus_0x44':0,'object_word_plus_0x10':'not 5',
        'short_path':'3e669c -> 3e68bc -> 3e6fa4 -> 3e6a70',
        'store_destination':'r7+0x148 = parent_sp+4+0x148, if conditional stores execute',
      },
      'limits':[
        'The six earlier direct callees and their nested effects have not been fully audited for aliases to c146f728.',
        'r6 preservation across these callees is assumed for the conditional blne claim; parent code itself does not write r6.',
        'The chosen object words and gate are a consistent static witness, not measured camera state.',
        'This does not establish the value at 3d7970, persistent carrier or boot mode 5.',
        'No camera or firmware code was executed.',
      ],
    }
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'direct_calls_before_read':len(calls)-2,
                      'short_store_count':len(short_stores)}))


if __name__=='__main__':main()
