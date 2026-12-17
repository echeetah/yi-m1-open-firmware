#!/usr/bin/env python3
"""Read-only A32 audit of the four direct threshold-filter FIFO input slots."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2f6860,'bl','#0x2fc054'),
    (0x2f6864,'bl','#0x2fc138'),
    (0x2fc05c,'ldr','r1, [r0]'),
    (0x2fc060,'mov','r3, #0'),
    (0x2fc064,'str','r3, [r1, #0x268]'),
    (0x2fc0d4,'str','r3, [r1, #0x27c]'),
    (0x2fc140,'ldr','r0, [pc, #0x5ec]'),
    (0x2fc148,'str','r0, [r1, #0x290]'),
    (0x2fc168,'ldr','ip, [pc, #0x5c8]'),
    (0x2fc170,'str','ip, [r1, #0x2a4]!'),
    (0x2fbd4c,'ldr','r0, [r2, #0x228]'),
    (0x2fbd50,'add','r1, r2, #0x268'),
    (0x2fbd5c,'bl','#0x2fa50c'),
    (0x2fbd64,'ldr','r0, [r2, #0x22c]'),
    (0x2fbd68,'add','r1, r2, #0x27c'),
    (0x2fbd74,'bl','#0x2fa50c'),
    (0x2faa60,'add','r1, r0, #0x290'),
    (0x2faa70,'bl','#0x2fa50c'),
    (0x2faa78,'add','r1, r0, #0x2a4'),
    (0x2faa8c,'b','#0x2fa50c'),
    (0x2fa510,'ldr','r3, [pc, #0x24c]'),
    (0x2fa514,'ldr','r2, [r3]'),
    (0x2fa518,'str','r2, [sp]'),
    (0x2fa584,'ldrne','r3, [r1]'),
    (0x2fa588,'cmpne','r3, #0'),
    (0x2fa58c,'popeq','{r0, pc}'),
    (0x2fa590,'str','r3, [sp]'),
    (0x2fa594,'ldrb','r3, [sp]'),
    (0x2fa598,'ldrb','r2, [sp, #1]'),
    (0x2fa59c,'ldrb','r1, [sp, #2]'),
    (0x2fa5a0,'ldrb','r0, [sp, #3]'),
    (0x2fa5a4,'bl','#0x2f6070'),
]


def main():
    out=Path(sys.argv[1])
    if out.exists(): raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for pc,mnemonic,operands in ANCHORS:
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),(hex(pc),row)
        anchors.append(row)
    for pc,value in {0x2fc140:0x0201805d,0x2fc168:0x0201805e,
                     0x2fa510:0x85d4e8}.items():
        assert im.disasm(pc,pc+4)[0]['literal']['u32']==f'0x{value:08x}'
    assert im.u32(0x85d4e8)==0
    callers=im.branch_candidates([0x2fa50c])['0x002fa50c']
    expected={0x2faa70,0x2faa8c,0x2fbd5c,0x2fbd74}
    assert {int(row['vma'],16) for row in callers}==expected
    slots={0x268:0,0x27c:0,0x290:0x0201805d,0x2a4:0x0201805e}
    init_rows=[dict(offset=f'0x{off:03x}',word=f'0x{word:08x}',
                    fifo_bytes=word.to_bytes(4,'big').hex(' ')) for off,word in slots.items()]
    assert not any((word&0xffff) in (0x8054,0xc054) for word in slots.values())
    # Syntactic store scan is bounded to the relevant task module and exact
    # immediate offsets. It cannot exclude aliases or wider copies.
    offsets={0x268,0x27c,0x290,0x2a4}
    module_stores=[]
    for row in im.disasm(0x2f5000,0x2fe000):
        if row['mnemonic'].startswith('str') and any(f'#0x{x:x}]' in row['operands'] for x in offsets):
            module_stores.append(row)
    assert {int(row['vma'],16) for row in module_stores}=={0x2fc064,0x2fc0d4,0x2fc148,0x2fc170}
    result=dict(
        scope='Four direct callers of 2fa50c and known local initializer of their source words. The module-local exact-offset store scan is not a complete writer census.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,direct_callers=callers,known_initialized_slots=init_rows,
        bounded_module_stores=module_stores,
        windows={
            'initializer_order':im.disasm(0x2f6858,0x2f6870),
            'zero_initializer':im.disasm(0x2fc054,0x2fc138),
            'fixed_initializer':im.disasm(0x2fc138,0x2fc188),
            'callers':im.disasm(0x2faa5c,0x2faa90)+im.disasm(0x2fbd44,0x2fbd78),
            'filter_and_enqueue':im.disasm(0x2fa50c,0x2fa5bc),
        },
        limitations=[
            'Computed-address stores, copies, writes in other modules and runtime mutations are not excluded.',
            'The four initialized slot words do not prove their values at the time of threshold-filter enqueue.',
            'No physical-button, HTTP/BLE or camera observation is inferred from these slot values.',
        ],
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('2fa5a4: known initial slot words 0, 0, 0201805d, 0201805e; no initial 8054')


if __name__=='__main__':main()
