#!/usr/bin/env python3
"""Read-only source trace for two stack-slot pointers reaching 0x2dd118."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS={
    0x2d5c80:('str','r6, [sp, #8]'),
    0x2d5d54:('add','r1, sp, #8'),
    0x2d5d58:('mov','r0, #0'),
    0x2d5d5c:('bl','#0x2d9018'),
    0x2d5dac:('ldr','r1, [sp, #8]'),
    0x2d5dbc:('bne','#0x2d5ea8'),
    0x2d5eac:('bl','#0x2dd118'),
    0x2d6384:('str','r0, [sp, #8]'),
    0x2d645c:('add','r1, sp, #8'),
    0x2d6460:('mov','r0, #1'),
    0x2d6464:('bl','#0x2d9018'),
    0x2d64b4:('ldr','r1, [sp, #8]'),
    0x2d64c0:('bne','#0x2d65d8'),
    0x2d65e0:('bl','#0x2dd118'),
    0x2d901c:('movs','r4, r0'),
    0x2d9020:('mov','r5, r1'),
    0x2d9024:('ldreq','r1, [pc, #0x6d8]'),
    0x2d9028:('ldrne','r1, [pc, #0x6d8]'),
    0x2d902c:('mvn','r2, #0'),
    0x2d9030:('ldr','r0, [r1]'),
    0x2d9034:('mov','r1, sp'),
    0x2d9038:('bl','#0x1962ec'),
    0x2d9044:('strlt','r1, [r5]'),
    0x2d9054:('ldr','r3, [sp]'),
    0x2d9068:('str','r3, [r5]'),
    0x1962f4:('mov','r5, r0'),
    0x196310:('mov','r7, r1'),
    0x196314:('mov','r6, r2'),
    0x196388:('ldr','r1, [pc, #0x290]'),
    0x19638c:('mov','r0, #0x34'),
    0x196390:('mla','r4, r5, r0, r1'),
    0x196404:('mov','r0, r7'),
    0x19640c:('bl','#0x18dbb0'),
    0x19641c:('ldr','r0, [sp, #8]'),
    0x196428:('mov','r0, r7'),
    0x19642c:('bl','#0x18dbb0'),
    0x196458:('ldr','sl, [r4]'),
    0x196464:('ldr','r2, [sl, #0x40]'),
    0x19646c:('ldr','r1, [sl, #0x3c]'),
    0x196470:('mov','r0, r7'),
    0x196474:('bl','#0x18dbb0'),
}


def main():
    target=Path(sys.argv[1])
    if target.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    rows=[]
    for a,(m,o) in ANCHORS.items():
        ins=im.disasm(a,a+4)[0]
        assert (ins['mnemonic'],ins['operands'])==(m,o),ins
        rows.append(ins)
    assert im.disasm(0x2d9024,0x2d9028)[0]['literal']['u32']=='0xc09d9a38'
    assert im.disasm(0x2d9028,0x2d902c)[0]['literal']['u32']=='0xc09d9a84'
    assert im.disasm(0x196388,0x19638c)[0]['literal']['u32']=='0xc15cd6e0'
    for a in (0xc09d9a38,0xc09d9a84):assert im.u32(a)==0xffffffff
    calls=im.branch_candidates([0x2d9018])['0x002d9018']
    assert [int(x['vma'],16) for x in calls]==[0x2d5d5c,0x2d6464]
    result={
      'scope':'Two direct A32 callers of 0x2d9018, local pointer output and two branches inside 0x1962ec. Queue producer, live handle and indirect callers are open.',
      'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
      'tool_sha256':sha(Path(__file__).read_bytes()),
      'anchors':rows,'direct_callers':calls,
      'saved_handle_initializers':[im.span(a,4) for a in (0xc09d9a38,0xc09d9a84)],
      'caller_0':im.disasm(0x2d5c64,0x2d5c90)+im.disasm(0x2d5d48,0x2d5d68)+
                 im.disasm(0x2d5da0,0x2d5dc0),
      'caller_1':im.disasm(0x2d6368,0x2d6390)+im.disasm(0x2d6450,0x2d6470)+
                 im.disasm(0x2d64a8,0x2d64c4),
      'receiver':im.disasm(0x2d9018,0x2d90a8),
      'queue_receive_entry':im.disasm(0x1962ec,0x1963c0),
      'queue_receive_copy_paths':im.disasm(0x1963c0,0x196480),
    }
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} exact anchors; {len(calls)} direct receiver callers; two handles init -1')


if __name__=='__main__':main()
