#!/usr/bin/env python3
"""SHA-bound map of 19 saved HTTP handlers that emit low type 0..0x12."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


# HTTP index, exact name, output type, type setter, output store, setter register.
ROWS = [
    (0,'GetFileList',0,0x154fb8,0x154fc0,'r0'),
    (1,'GetFileInfo',1,0x1550d8,0x1550e0,'r0'),
    (2,'GetFile',3,0x15527c,0x155288,'r0'),
    (3,'DeleteFile',2,0x15536c,0x155378,'r0'),
    (4,'DeleteMLFile',11,0x155494,0x155498,'r0'),
    (5,'CheckPreUpdate',4,0x1554ac,0x1554b4,'r2'),
    (6,'UpdateFW',5,0x1554c8,0x1554cc,'r1'),
    (7,'UpdateLenFW',6,0x1554e8,0x1554ec,'r1'),
    (8,'GetCameraStatus',7,0x155504,0x1554b4,'r2'),
    (9,'GetMLFileList',9,0x155538,0x15553c,'r0'),
    (10,'UploadML',10,0x1555d4,0x1555d8,'r0'),
    (11,'CloseAP',8,0x1555f0,0x1554b4,'r2'),
    (31,'StartMovieStream',14,0x156104,0x156110,'r0'),
    (32,'StopMovieStream',15,0x156130,0x156138,'r1'),
    (33,'PauseMovieStream',16,0x156158,0x156138,'r1'),
    (34,'ResumeMovieStream',17,0x156178,0x156138,'r1'),
    (35,'ChangeCurrentFrame',18,0x15628c,0x156294,'r0'),
    (38,'VideoRecordingStart',12,0x15640c,0x1554b4,'r2'),
    (39,'VideoRecordingStop',13,0x156414,0x1554b4,'r2'),
]
CASE_TARGETS = [
    0x1547e0,0x1547e8,0x154804,0x154860,0x154908,0x1549b8,
    0x1549e4,0x154a00,0x154b10,0x154b40,0x154b48,0x154b64,
    0x154b78,0x154b9c,0x154bac,0x154bb4,0x154bbc,0x154bc4,0x154bc8,
]


def check(im, pc, mnemonic, operands):
    row=im.disasm(pc,pc+4)[0]
    assert (row['mnemonic'],row['operands'])==(mnemonic,operands),row
    return row


def main():
    dest=Path(sys.argv[1])
    if dest.exists(): raise SystemExit('refusing to replace evidence')
    im=Image()
    assert [im.u32(0x6b8304+4*i) for i in range(19)]==CASE_TARGETS
    assert len({row[0] for row in ROWS})==19
    assert sorted(row[2] for row in ROWS)==list(range(19))
    entries=[]
    for http_index,name,typ,setter,store,register in ROWS:
        pair=0x6b86ac+8*http_index
        assert im.string(im.u32(pair))==name
        handler=im.u32(pair+4)
        setter_row=im.disasm(setter,setter+4)[0]
        assert setter_row['mnemonic']=='mov'
        assert setter_row['operands']==f'{register}, #{hex(typ) if typ>9 else typ}'
        store_row=im.disasm(store,store+4)[0]
        assert store_row['mnemonic'] in ('str','stm')
        entries.append(dict(http_index=http_index,name=name,
                            handler=f'0x{handler:08x}',type=typ,
                            type_setter=setter_row,output_store=store_row,
                            case_target=f'0x{CASE_TARGETS[typ]:08x}',
                            saved_pair=im.span(pair,8),
                            saved_case_word=im.span(0x6b8304+4*typ,4)))
    paths=[
        (0x155508,'b','#0x1554b0'),
        (0x1554b0,'mov','r0, r2'),
        (0x1554b4,'str','r0, [ip]'),
        (0x1555f8,'mov','r0, r2'),
        (0x1555fc,'b','#0x1554b4'),
        (0x15640c,'mov','r2, #0xc'),
        (0x156410,'b','#0x1555f4'),
        (0x156414,'mov','r2, #0xd'),
        (0x156418,'b','#0x1555f4'),
        (0x1555f4,'ldr','ip, [sp]'),
        (0x15615c,'b','#0x156134'),
        (0x15617c,'b','#0x156134'),
        (0x156134,'mov','r3, #4'),
        (0x156138,'stm','ip, {r1, r2, r3}'),
        (0x15692c,'ldr','r1, [pc, #0x50]'),
        (0x156934,'bl','#0x18dbb0'),
        (0x156938,'ldr','r0, [r5]'),
        (0x15693c,'cmp','r0, #0x12'),
        (0x156940,'bhi','#0x156958'),
        (0x156948,'ldr','r2, [r1, r0, lsl #2]'),
        (0x156950,'blx','r2'),
        (0x154868,'bl','#0x14dea4'),
        (0x14dea4,'ldr','r0, [r4]'),
        (0x14dea8,'cmp','r0, #0'),
        (0x14deac,'mov','pc, lr'),
    ]
    verified=[check(im,*a) for a in paths]
    assert im.disasm(0x15692c,0x156930)[0]['literal']['u32']=='0x006b8304'
    targets=[0x14fe54,0x186118,0x186000,0x185f70,0x1499bc,
             0x14e3ac,0x253b4,0x1862fc,0x14deec,0x14dea4]
    candidates=im.branch_candidates(targets)
    bounded={f'0x{target:08x}':[
        row for row in candidates[f'0x{target:08x}']
        if 0x1547e0 <= int(row['vma'],16) < 0x154bd0]
        for target in targets}
    assert all(not bounded[f'0x{target:08x}'] for target in targets[:-1])
    assert [row['vma'] for row in bounded['0x0014dea4']]==['0x00154868']
    result=dict(scope='Exact saved table entries and direct output type stores for 19 HTTP handlers, including shared tails. This does not prove parser success, runtime pointer values or transitive case side effects.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                entries=entries,low_case_table=im.span(0x6b8304,19*4),
                verified_shared_path_anchors=verified,
                dispatcher_window=im.disasm(0x156924,0x156958),
                get_file_case_window=im.disasm(0x154860,0x154898),
                local_helper_14dea4=im.disasm(0x14dea4,0x14deb0),
                bounded_direct_branch_candidates=bounded,
                limitations=[
                    'For shared tails the saved branch paths are checked explicitly; the map still assumes no abnormal register clobbering before the output store.',
                    'The case table is copied to stack; a later alias or runtime mutation of stack entries is not excluded.',
                    'No negative claim is made about transitive case effects, GUI events, BLE state, or the 11 remaining HTTP names.',
                    'No direct A32 branch encoding to nine named confirmation/GUI targets in 0x1547e0..0x154bd0 excludes only those immediate target encodings in that bounded interval, not tails or callees.',
                    'Case 3 GetFile calls 0x14dea4, a distinct routine from the 0x14deec ring sender; similar prefix is not identity.',
                ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('19 low-type HTTP handlers mapped to 19 saved case targets')


if __name__=='__main__':main()
