#!/usr/bin/env python3
"""Bounded initializer and apparent-store triage for runtime pointer c14616d4."""
import json
import re
import sys
from pathlib import Path

from trusted_image import Image, sha


TARGET=0xc14616d4
ANCHORS={
    0xdec0:('bl','#0x2f5c34'),
    0x2f5c34:('push','{r4, r5, lr}'),
    0x2f5c40:('ldr','r1, [pc, #0xa28]'),
    0x2f5c44:('ldr','r0, [pc, #0xa40]'),
    0x2f5c4c:('str','r0, [r1]'),
    0x2f5c50:('mov','r1, #0xf1'),
    0x2f5c54:('bl','#0x18df70'),
    0x2f5cb8:('ldr','r0, [pc, #0x9d4]'),
    0x2f6164:('ldr','r1, [pc, #0x510]'),
    0x2f6184:('str','r0, [r1]'),
    0x2f9598:('ldr','r2, [r1, #0x3ac]'),
    0x2f95d0:('strheq','r1, [r2]'),
    0x2fcff0:('ldr','r1, [pc, #0x198]'),
    0x2fcff8:('strh','r0, [r1]'),
    0x2fd1f0:('ldr','r1, [r4]'),
    0x2fd1f8:('str','r3, [r1]'),
    0x2fd92c:('ldr','r0, [pc, #-0xe0]'),
    0x2fd930:('ldr','r1, [r0]'),
}

RAW_CANDIDATES=[(0x2f5c40,0x2f5c4c),(0x2f6150,0x2f6184),
                (0x2f9590,0x2f95d0),(0x2fcfd8,0x2fcff8),
                (0x2fd1b8,0x2fd1f8)]


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    anchors=[]
    for address,expected in ANCHORS.items():
        row=image.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert image.disasm(0x2f5c40,0x2f5c44)[0]['literal']['u32']=='0xc14616d4'
    assert image.disasm(0x2f5c44,0x2f5c48)[0]['literal']['u32']=='0xdf368c00'
    assert image.disasm(0x2f5cb8,0x2f5cbc)[0]['literal']['u32']=='0xdf369c00'
    assert image.disasm(0x2fd92c,0x2fd930)[0]['literal']['u32']=='0xc14616d4'
    calls=image.branch_candidates([0x2f5c34])['0x002f5c34']
    assert [r['vma'] for r in calls]==['0x0000dec0']
    neighbors=json.loads(Path('evidence/dialog-object-pointer-neighbors-v1.json').read_text())
    assert neighbors['manifest_sha256']==sha((image.directory/'MANIFEST.json').read_bytes())
    values={r['vma']:int(r['value'],16) for r in neighbors['literals']}
    candidates=[]
    for literal,refs in neighbors['references'].items():
        for ref in refs:
            source=int(ref['vma'],16)
            register=ref['operands'].split(',')[0]
            for row in image.disasm(source+4,source+0x44):
                if not row['mnemonic'].startswith(('str','stm')):continue
                m=re.search(r'\['+re.escape(register)+r'(?:, #(-?0x[0-9a-f]+|-?\d+))?\]',row['operands'])
                if not m:continue
                offset=int(m.group(1),0) if m.group(1) else 0
                if values[literal]+offset==TARGET:
                    candidates.append((source,int(row['vma'],16)))
    assert candidates==RAW_CANDIDATES,candidates
    result={'scope':'Initializer 0x2f5c34, direct branch caller and 0x40-byte apparent-store windows after 137 neighborhood PC-relative refs. Five raw syntactic candidates are triaged by explicit intervening register rewrites. This is not a full whole-program alias/writer proof.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'anchors':anchors,'initializer_caller':calls,
            'raw_store_candidates':[{'literal_ref':f'0x{a:08x}','store':f'0x{b:08x}'} for a,b in candidates],
            'direct_slot_writer':'0x002f5c4c',
            'intervening_redefinitions':[
                {'candidate':'0x002f6184','at':'0x002f6164','new_base':'0xc09df99c'},
                {'candidate':'0x002f95d0','at':'0x002f9598','new_base':'runtime object+0x3ac'},
                {'candidate':'0x002fcff8','at':'0x002fcff0','new_base':'0xc14c602c'},
                {'candidate':'0x002fd1f8','at':'0x002fd1f0','new_base':'[r4]'},
            ],
            'windows':{
                'initializer':image.disasm(0x2f5c34,0x2f5c60),
                'false_6184':image.disasm(0x2f6150,0x2f6188),
                'false_95d0':image.disasm(0x2f9590,0x2f95d4),
                'false_cff8':image.disasm(0x2fcfd8,0x2fcffc),
                'false_d1f8':image.disasm(0x2fd1b8,0x2fd1fc),
            }}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; 1 direct slot initializer; 4 local false positives')


if __name__=='__main__':main()
