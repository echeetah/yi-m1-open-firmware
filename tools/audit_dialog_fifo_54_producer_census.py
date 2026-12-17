#!/usr/bin/env python3
"""Read-only bounded classification of direct FIFO enqueuers for byte2/3 80/c0 54."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


def check(im, pc, mnemonic, operands):
    row=im.disasm(pc,pc+4)[0]
    assert (row['mnemonic'],row['operands'])==(mnemonic,operands),(hex(pc),row)
    return row


def main():
    out=Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im=Image()
    callers=im.branch_candidates([0x2f6070])['0x002f6070']
    caller_pcs={int(row['vma'],16) for row in callers}
    expected={0x2f6810,0x2f6a20,0x2f6da8,0x2f7aac,0x2f7b20,
              0x2f9b10,0x2f9ddc,0x2fa5a4,0x2fb35c,0x2fb418,
              0x2fb554,0x2fba44,0x2fbc34,0x2fbcc8,0x2fd080}
    assert caller_pcs==expected
    anchors=[
        (0x2f6078,'orr','ip, r3, r0, lsl #24'),
        (0x2f6080,'orr','ip, ip, r1, lsl #16'),
        (0x2f6088,'orr','ip, ip, r2, lsl #8'),
        (0x2f6104,'cmp','r5, #0x40'),
        (0x2f610c,'strblo','r1, [ip, #0xf]'),
        (0x2f6110,'strblo','r2, [ip, #0x10]'),
        (0x2f6114,'strblo','r3, [ip, #0x11]'),
        (0x2f6118,'strblo','r0, [ip, #0xe]'),
        (0x2f6a14,'ldr','r1, [pc, #0x4f0]'),
        (0x2f6a18,'orr','r3, r0, r1'),
        (0x2f6a1c,'bl','#0x2f6f28'),
        (0x2f9ae8,'subs','r0, r6, #2'),
        (0x2f9aec,'cmp','r0, #2'),
        (0x2f9af0,'ldrls','r1, [pc, #0xc44]'),
        (0x2f9af4,'ldrhi','r3, [pc, #0xc44]'),
        (0x2f9af8,'ldrls','r3, [r1, r6, lsl #2]'),
        (0x2fb340,'ldrne','r3, [pc, #0x3e0]'),
        (0x2fb344,'ldreq','r3, [pc, #0x3e0]'),
        (0x2fb400,'ldr','r3, [pc, #0x334]'),
        (0x2fb414,'mov','r3, #0x56'),
        (0x2fb53c,'ldr','r3, [pc, #0x204]'),
        (0x2fb550,'mov','r3, #0x96'),
        (0x2fba2c,'ldr','r3, [pc, #0xcdc]'),
        (0x2fba40,'mov','r3, #1'),
        (0x2fbc1c,'ldr','r3, [pc, #0xaf8]'),
        (0x2fbc30,'mov','r3, #0x28'),
        (0x2fbcac,'ldr','r3, [pc, #0xa70]'),
        (0x2fbcc4,'mov','r3, #2'),
        (0x2f7b04,'strne','r3, [r0, #0x320]'),
        (0x2f7a9c,'push','{r0, lr}'),
        (0x2f7aa0,'and','r3, r0, #0xff'),
        (0x2f7aac,'bl','#0x2f6070'),
        (0x2fbe54,'str','r4, [r2, #0x320]'),
        (0x2f6d94,'ldrbne','r0, [sp, #3]'),
        (0x2f6d98,'ldrbne','r3, [sp]'),
        (0x2f6d9c,'ldrbne','r2, [sp, #1]'),
        (0x2f6da0,'ldrbne','r1, [sp, #2]'),
        (0x2f6da8,'blne','#0x2f6070'),
    ]
    checked=[check(im,*row) for row in anchors]
    literals={
        0x2f6a14:0x020180c0,
        0x2f9af0:0x85d4d0,
        0x2f9af4:0x02018021,
        0x2fb340:0x02018007,
        0x2fb344:0x02018003,
        0x2fb400:0x02018056,
        0x2fb53c:0x02018096,
        0x2fba2c:0x02018001,
        0x2fbc1c:0x02018028,
        0x2fbcac:0x02018002,
    }
    for pc,value in literals.items():
        assert im.disasm(pc,pc+4)[0]['literal']['u32']==f'0x{value:08x}'
    table=[im.u32(0x85d4d0+4*i) for i in range(2,5)]
    assert table==[0x02018022,0x02018023,0x02018024]
    fixed={
        0x2f9b10:[0x02018021]+table,
        0x2fb35c:[0x02018003,0x02018007],
        0x2fb418:[0x02018056],
        0x2fb554:[0x02018096],
        0x2fba44:[0x02018001],
        0x2fbc34:[0x02018028],
        0x2fbcc8:[0x02018002],
    }
    fixed_rows=[]
    for pc,words in fixed.items():
        encoded=[]
        for w in words:
            b=w.to_bytes(4,'big')
            assert b[2]==0x80 and b[3]!=0x54
            encoded.append(dict(word=f'0x{w:08x}',fifo_bytes=b.hex(' ')))
        fixed_rows.append(dict(call=f'0x{pc:08x}',cases=encoded))
    assert not any(((0x020180c0|byte)&0xff)==0x54 for byte in range(256))
    dynamic=[0x2f6810,0x2f6da8,0x2f9ddc,0x2fa5a4,0x2fd080]
    deferred=[0x2f7aac,0x2f7b20]
    assert len(fixed_rows)+1+len(dynamic)+len(deferred)==15
    # Only a bounded scan of this module: computed aliases elsewhere can write +0x320.
    nearby_slot_stores=[row for row in im.disasm(0x2f5000,0x2fe000)
                        if row['mnemonic'].startswith('str') and '#0x320]' in row['operands']]
    assert {int(row['vma'],16) for row in nearby_slot_stores}=={0x2f7b04,0x2fbe54}
    result=dict(
        scope='All 15 aligned direct A32 branch encodings to FIFO enqueue 2f6070; eight local fixed-value exclusions, two feedback/deferred cases, five still-dynamic candidates. Not a complete runtime or indirect-call proof.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        direct_callers=callers,
        fixed_exclusions=fixed_rows,
        or_exclusion=dict(call='0x002f6a20',base='0x020180c0',reason='low byte retains bits 7 and 6 and therefore cannot equal 0x54'),
        deferred_or_feedback=[f'0x{x:08x}' for x in deferred],
        unresolved_dynamic=[f'0x{x:08x}' for x in dynamic],
        rodata_table=[dict(vma=f'0x{0x85d4d0+4*i:08x}',word=f'0x{w:08x}') for i,w in zip(range(2,5),table)],
        nearby_slot_stores=nearby_slot_stores,
        windows={
            'fifo_enqueue':im.disasm(0x2f6070,0x2f6130),
            'or_case':im.disasm(0x2f69e0,0x2f6a28),
            'table_case':im.disasm(0x2f9ae8,0x2f9b14),
            'fixed_cases':[row for pc in (0x2fb35c,0x2fb418,0x2fb554,0x2fba44,0x2fbc34,0x2fbcc8)
                           for row in im.disasm(pc-0x20,pc+4)],
            'deferred_case':im.disasm(0x2f7a9c,0x2f7ab0)
                            +im.disasm(0x2f7af8,0x2f7b24)
                            +im.disasm(0x2fbe04,0x2fbe58),
            'dynamic_call_windows':[row for pc in dynamic for row in im.disasm(pc-0x24,pc+4)],
        },
        limitations=[
            'The five dynamic callsites may supply matching bytes; their producer/state chains require separate tracing.',
            '2f7aac replays a saved word whose local writer is 2f7b04, but computed writes outside the bounded module and runtime state are not excluded.',
            'Aligned direct branches do not cover indirect calls or variable-address aliases to the FIFO enqueue function.',
        ],
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('FIFO 54 census: eight fixed-value exclusions, two deferred/feedback, five dynamic direct candidates')


if __name__=='__main__':
    main()
