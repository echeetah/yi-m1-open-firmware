#!/usr/bin/env python3
"""Selected pairing branch/data facts; no synthetic input or patch is delivered."""
import json
from pathlib import Path
from trusted_image import Image,OPEN,sha


def main():
    im=Image()
    assert im.read(0x150378,4).hex()=='0600000a'
    word=im.u32(0x150378);imm=word & 0xffffff
    if imm & 0x800000:imm-=0x1000000
    assert 0x150378+8+4*imm==0x150398
    assert im.read(0xf10c,8).hex()=='000091e51eff2fe1'
    table=[]
    for a,n in ((0x4408c0,20),(0x4408d4,32)):
        row=im.span(a,n); b=im.read(a,n)
        row['u16_pairs']=[[f'0x{int.from_bytes(b[i:i+2],"little"):04x}',f'0x{int.from_bytes(b[i+2:i+4],"little"):04x}'] for i in range(0,n,4)]
        table.append(row)
    cases=[]
    for r7 in (0,1,2):
        for flag in (0,1):
            original=0x15037c if r7==1 or flag!=0 else 0x150398
            cases.append(dict(r7=r7,word_at_c1514a14=flag,
                              original_next_block=f'0x{original:08x}',
                              after_hypothetical_NOP_next_block='0x0015037c'))
    result=dict(status='static_branch_and_input_table_contract_partial',hardware_validation=False,
                ready_to_flash=False,working_without_touch_confirmed=False,
                original_branch=im.span(0x150378,4),target='0x00150398',
                truth_table_scope='mathematical conditions read from ARM instructions, not execution',
                truth_table=cases,tables=table,
                getter=im.disasm(0x14b858,0x14b860)+im.disasm(0xf10c,0xf114),
                source_sha256=sha(Path(__file__).read_bytes()),
                trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                unknowns=['no physical-key to dialog-confirm closure',
                          'no HTTP/BLE/USB endpoint for synthetic input established',
                          'USB restore/NVRAM writers not completely traced',
                          'pair/session state and full original 0x0014fe54(1) path not executed'])
    with (OPEN/'evidence/directive-p2/contract.json').open('x') as f:json.dump(result,f,indent=2)
    print(json.dumps(dict(status=result['status'],cases=len(cases),working_without_touch_confirmed=False)))


if __name__=='__main__':main()
