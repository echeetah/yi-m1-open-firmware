#!/usr/bin/env python3
"""Read-only, bounded caller probe for the two named update-file tasks."""
import json
import struct
import argparse
from pathlib import Path

from trusted_image import BASES, Image, OPEN, sha


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.exists():raise FileExistsError(a.output)
    im=Image()
    targets=(0x1549b8,0x1549e4,0x151734,0x10f940)
    direct=im.branch_candidates(targets)
    words={}
    for target in (*targets,0x6b8318,0x6b831c,0x6b8300,0x6b8304,0xc1514bb0):
        needle=struct.pack('<I',target)
        hits=[]
        for name,blob in im.blobs.items():
            at=0
            while (at:=blob.find(needle,at))>=0:
                hits.append(dict(section=name,vma=f'0x{BASES[name]+at:08x}',aligned=(at%4==0)))
                at+=1
        words[f'0x{target:08x}']=hits
    windows=[]
    for target in (0x1549b8,0x1549e4):
        for item in direct[f'0x{target:08x}']:
            a=int(item['vma'],16)
            windows.append(dict(caller=f'0x{a:08x}',rows=im.disasm(max(BASES['text'],a-24),a+28)))
    for target in (0x6b8318,0x6b831c,0x6b8300,0x6b8304):
        for item in words[f'0x{target:08x}']:
            if item['section']=='text' and item['aligned']:
                at=int(item['vma'],16)
                windows.append(dict(literal=f'0x{at:08x}',rows=im.disasm(max(BASES['text'],at-32),at+36)))
    dispatch_rows=im.disasm(0x156600,0x156978)
    table=im.span(0x6b8300,0x50)
    assert im.u32(0x6b8304+5*4)==0x1549b8
    assert im.u32(0x6b8304+6*4)==0x1549e4
    assert im.u32(0x156984)==0x6b8304
    anchors={
        0x156928:('mov','r2, #0x4c'),
        0x15692c:('ldr','r1, [pc, #0x50]'),
        0x156934:('bl','#0x18dbb0'),
        0x156938:('ldr','r0, [r5]'),
        0x15693c:('cmp','r0, #0x12'),
        0x156940:('bhi','#0x156958'),
        0x156948:('ldr','r2, [r1, r0, lsl #2]'),
        0x156950:('blx','r2'),
        0x1549cc:('ldr','ip, [pc, #0xdc]'),
        0x1549f8:('ldr','ip, [pc, #0xb8]'),
        0x1549fc:('b','#0x1549d0'),
    }
    audit=[]
    for pc,(mnemonic,operands) in anchors.items():
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),row
        audit.append(row)
    result=dict(scope='canonical sections; exact words and direct A32 branches only, no runtime reachability',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                tool_sha256=sha(Path(__file__).read_bytes()),direct=direct,words=words,
                pointer_table_bytes=table,dispatch_rows=dispatch_rows,
                exact_instruction_audit=audit,windows=windows)
    a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='pass',audited_instructions=len(audit),
                          direct_counts={k:len(v) for k,v in direct.items()},
                          word_counts={k:len(v) for k,v in words.items()})))

if __name__=='__main__':main()
