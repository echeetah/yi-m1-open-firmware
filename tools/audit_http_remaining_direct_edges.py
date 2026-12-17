#!/usr/bin/env python3
"""Read-only direct A32 branch census for eleven remaining HTTP handler intervals."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


REMAINING = [
    (20,'RCFNSet',0x15591c,0x18d608),
    (24,'RCWBSet',0x155b60,0x1623f0),
    (27,'RCDoFocus',0x155df8,0x1623e8),
    (29,'RCCancelShooting',0x155f1c,0x150fcc),
    (30,'RCCancelShooting1',0x155f78,0x150fcc),
    (36,'RCMFAdjust',0x156340,0x29e98),
    (37,'RCDShootCntSet',0x1563f8,0x191a74),
    (41,'RCVASwitchSet',0x156548,0x7db2c),
    (42,'RCVAVolSet',0x156600,0x191a74),
    (43,'RCVANoiseReduceSet',0x15667c,0x7db2c),
    (44,'RCEisSwitchSet',0x156794,0x1601f4),
]
NAMED = [0x14fe54,0x186118,0x186000,0x185f70,0x1499bc,
         0x14e3ac,0x253b4,0x1862fc,0x14deec]
CONTROLS = [0x1623e8,0x1623f0]


def main():
    dest=Path(sys.argv[1])
    if dest.exists(): raise SystemExit('refusing to replace evidence')
    im=Image()
    all_commands=[]
    for i in range(45):
        p=0x6b86ac+8*i
        all_commands.append((i,im.string(im.u32(p)),im.u32(p+4)))
    assert all(all_commands[i][2]<all_commands[i+1][2] for i in range(44))
    known_low={0,1,2,3,4,5,6,7,8,9,10,11,31,32,33,34,35,38,39}
    known_high={12,13,14,15,16,17,18,19,21,22,23,25,26,28,40}
    remaining={r[0] for r in REMAINING}
    assert known_low.isdisjoint(known_high)
    assert known_low|known_high|remaining==set(range(45))

    targets=NAMED+CONTROLS
    branches=im.branch_candidates(targets)
    entries=[]
    for i,name,positive_pc,positive_target in REMAINING:
        got=all_commands[i]
        assert got[1]==name
        start=got[2]
        end=all_commands[i+1][2] if i<44 else 0x1567a0
        assert start<=positive_pc<end
        row=im.disasm(positive_pc,positive_pc+4)[0]
        assert row['mnemonic']=='bl' and row['operands']==f'#0x{positive_target:x}',row
        hits={f'0x{target:08x}':[
            x for x in branches[f'0x{target:08x}']
            if start<=int(x['vma'],16)<end]
            for target in targets}
        assert all(not hits[f'0x{target:08x}'] for target in NAMED)
        entries.append(dict(index=i,name=name,start=f'0x{start:08x}',
                            end_exclusive=f'0x{end:08x}',
                            pair=im.span(0x6b86ac+8*i,8),
                            positive_call=row,direct_named_target_hits=hits))
    assert [x['vma'] for x in entries[1]['direct_named_target_hits']['0x001623f0']]==[
        '0x00155b60','0x00155b7c']
    assert [x['vma'] for x in entries[2]['direct_named_target_hits']['0x001623e8']]==[
        '0x00155df8']
    wrapper_anchors=[]
    for pc,mnemonic,operands in [
        (0x1623e8,'ldr','r2, [pc, #0x394]'),
        (0x1623ec,'b','#0xed898'),
        (0xed898,'strh','r0, [r2]'),
        (0xed89c,'strh','r1, [r2, #2]'),
        (0x1623f0,'ldr','r1, [pc, #0x38c]'),
        (0x1623f4,'b','#0x40e20'),
        (0x40e20,'str','r0, [r1, #4]'),
    ]:
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),row
        wrapper_anchors.append(row)
    assert im.disasm(0x1623e8,0x1623ec)[0]['literal']['u32']=='0xc14344fc'
    assert im.disasm(0x1623f0,0x1623f4)[0]['literal']['u32']=='0xc14344fc'
    result=dict(scope='All eleven saved HTTP handler intervals remaining after 19 low-type and 15 high-type maps; exact direct A32 branch encoding census to nine named targets, plus two positive target controls. No transitive/indirect exclusion.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                covered_index_sets=dict(low=sorted(known_low),high=sorted(known_high),
                                        remaining=sorted(remaining)),
                named_targets=[f'0x{x:08x}' for x in NAMED],
                positive_controls=[f'0x{x:08x}' for x in CONTROLS],
                positive_wrapper_anchors=wrapper_anchors,
                entries=entries,
                selected_windows=dict(
                    wb=im.disasm(0x155b40,0x155b88),
                    focus=im.disasm(0x155dd8,0x155e0c),
                    cancel=im.disasm(0x155f04,0x155f28),
                    eis=im.disasm(0x156770,0x15679c)),
                direct_wrapper_effects=['0x1623e8 -> 0xed898 stores r0/r1 as two halfwords at c14344fc+0/+2',
                                        '0x1623f0 -> 0x40e20 stores r0 as word at c14344fc+4'],
                limitations=[
                    'Handler ranges are adjacent saved entry-address intervals, not proven complete function CFGs; shared tails may lie outside.',
                    'The scan includes embedded data as raw aligned words but reports no named target hits; positive target controls are decoded as BL in known executable windows.',
                    'No direct branch encoding in these eleven intervals to named targets does not exclude helper, callback, queue, state-writer or indirect paths.',
                    'The index partition is a classification of established direct table routes and the remainder, not proof the remainder cannot use tables indirectly.',
                ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('11 remaining HTTP intervals: no direct named target; 3 positive control calls')


if __name__=='__main__':main()
