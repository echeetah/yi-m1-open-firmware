#!/usr/bin/env python3
"""Read-only trusted-byte window for PTBL startup mode 0x20 NAND path."""
import json
import argparse
from pathlib import Path
from trusted_image import Image,OPEN,sha

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.exists():raise FileExistsError(a.output)
    im=Image()
    ranges=((0x8b00,0x8bb0),(0x8c60,0x9308),(0x9c00,0x9c78),
            (0x5f34,0x5fd0),(0x233fdc,0x234064))
    windows=[dict(start=f'0x{s:08x}',end=f'0x{e:08x}',rows=im.disasm(s,e)) for s,e in ranges]
    anchors={
        0x2358f4:('bl','#0xaa7c'),
        0x235900:('ldr','r4, [pc, #0x528]'),
        0x235910:('bl','#0x9c00'),
        0x9c14:('movne','r0, #0x20'),
        0x9c1c:('strb','r0, [r4, #0xc]'),
        0x9c48:('str','r3, [r4, #8]'),
        0x8b08:('ldr','r7, [pc, #0x6f0]'),
        0x8b0c:('ldrb','r2, [r7, #0xc]'),
        0x8b44:('cmp','r2, #0x20'),
        0x8b60:('ldr','r5, [pc, #-0x920]'),
        0x8b88:('mov','pc, r0'),
        0x8e60:('mov','r0, #0x30'),
        0x8e64:('strh','r0, [r5, #0x18]'),
        0x8e68:('mov','r0, #0'),
        0x8e70:('strh','r0, [r5, #0x10]'),
        0x9288:('ldr','r1, [r7, #8]'),
        0x928c:('mov','r2, #0x200'),
        0x9290:('mov','r0, #0'),
        0x9294:('bl','#0x5f34'),
        0x5f38:('mov','r5, r0'),
        0x5f3c:('mov','r6, r2'),
        0x5f40:('mov','r4, r1'),
        0x5f90:('mov','r3, r6'),
        0x5f94:('mov','r2, r4'),
        0x5f98:('ldr','r1, [pc, #0xf44]'),
        0x5f9c:('mov','r0, #0x16'),
        0x5fa0:('bl','#0x233fdc'),
    }
    checks=[]
    for pc,(mnemonic,operands) in anchors.items():
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),row
        checks.append(row)
    assert im.u32(0x235e30)==0xc1574840
    assert im.u32(0x8248)==0x21801000
    assert im.u32(0x6ee4)==0x2180101c
    result=dict(scope='bounded decoded ARM bytes, not firmware execution',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                tool_sha256=sha(Path(__file__).read_bytes()),windows=windows,
                exact_instruction_audit=checks,ptbl_literal=im.span(0x235e30,4),
                mmio_base_literal=im.span(0x8248,4),
                io_data_port_literal=im.span(0x6ee4,4))
    a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='pass',rows=sum(len(x['rows']) for x in windows),
                          audited_instructions=len(checks))))

if __name__=='__main__':main()
