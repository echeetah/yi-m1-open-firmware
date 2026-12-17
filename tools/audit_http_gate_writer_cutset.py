#!/usr/bin/env python3
"""Bounded direct A32 branches from saved HTTP handlers/cases to A/B/C writers."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


REGIONS=[('http_handlers',0x154d2c,0x1567a0),
         ('low_type_cases',0x1547e0,0x154bd0),
         ('high_type_cases',0x162750,0x162bd0)]
WRITERS={
    'A_setter':0x14e7c4,
    'A_store_helper':0x14e778,
    'C_clear':0x14e808,
    'C_recompute':0x14e8ac,
    'C_recompute_inner':0x265b8,
    'B_setter':0x14b850,
    'B_direct_one':0x14bab0,
    'B_clear_callback':0x14b860,
    'GUI_gate_writer_interior':0x1860c4,
    'descriptor_alias_candidate':0x2dd118,
}
CONTROLS={
    'neighbor_byte_getter':0x14e6c8,
    'GetFile_helper':0x14dea4,
    'WB_store_helper':0x1623f0,
}


def main():
    dest=Path(sys.argv[1])
    if dest.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    all_targets=list(WRITERS.values())+list(CONTROLS.values())
    branches=im.branch_candidates(all_targets)
    hits={}
    for label,target in {**WRITERS,**CONTROLS}.items():
        hits[label]=dict(target=f'0x{target:08x}',regions={
            name:[row for row in branches[f'0x{target:08x}']
                  if start<=int(row['vma'],16)<end]
            for name,start,end in REGIONS})
    assert all(not region_hits for label in WRITERS
               for region_hits in hits[label]['regions'].values())
    expected={
        'neighbor_byte_getter':{'high_type_cases':[0x162a28,0x162ae4,0x162b1c]},
        'GetFile_helper':{'low_type_cases':[0x154868]},
        'WB_store_helper':{'http_handlers':[0x155b60,0x155b7c]},
    }
    for label,by_region in expected.items():
        for region,addresses in by_region.items():
            assert [int(x['vma'],16) for x in hits[label]['regions'][region]]==addresses
            for address in addresses:
                row=im.disasm(address,address+4)[0]
                assert row['mnemonic']=='bl' and row['operands'].startswith('#')
                assert int(row['operands'][1:],16)==int(hits[label]['target'],16)
    anchors=[]
    for pc,mnemonic,operands in [
        (0x14e6c8,'ldr','r1, [pc, #0x628]'),
        (0x14e6cc,'ldrsb','r0, [r1, #0xe]'),
        (0x14e6d0,'bx','lr'),
        (0x14dea4,'ldr','r0, [r4]'),
        (0x14dea8,'cmp','r0, #0'),
        (0x14deac,'mov','pc, lr'),
        (0x1623f0,'ldr','r1, [pc, #0x38c]'),
        (0x1623f4,'b','#0x40e20'),
        (0x40e20,'str','r0, [r1, #4]'),
    ]:
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),row
        anchors.append(row)
    assert im.disasm(0x14e6c8,0x14e6cc)[0]['literal']['u32']=='0xc09c1c54'
    assert im.disasm(0x1623f0,0x1623f4)[0]['literal']['u32']=='0xc14344fc'
    result=dict(scope='Direct A32 branch-encoding census only in three bounded saved HTTP handler/case ranges, to ten known writer/candidate entries and three positive controls. No transitive or runtime reachability theorem.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                regions=[dict(name=n,start=f'0x{s:08x}',end_exclusive=f'0x{e:08x}')
                         for n,s,e in REGIONS],
                targets=hits,positive_control_body_anchors=anchors,
                C_word='0xc09c1c5c',neighbor_byte='0xc09c1c62',
                limitations=[
                    'The three ranges include adjacent handler intervals and both saved case tables, but shared tails and callee bodies outside them are not scanned.',
                    'Encoded B/BL immediate targets only; BLX, data-driven callbacks, computed branches, queues and aliases remain open.',
                    '0x14e6c8 reads base+0xe, not C at base+8; this is a local getter, not proof of C mutation.',
                    'The selected targets are known writers/candidates from prior reports, not a complete whole-program writer set.',
                ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('three HTTP regions: no direct selected writer target; six positive calls')


if __name__=='__main__':main()
