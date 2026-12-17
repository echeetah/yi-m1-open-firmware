#!/usr/bin/env python3
"""Read-only A32 proof that the 2f9ddc local enqueue path has byte3 0x20."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2fbce4,'bl','#0x2f9b70'),
    (0x2f9b70,'push','{r0, r4, r5, r6, r7, sl, lr}'),
    (0x2f9b78,'ldr','r1, [pc, #0xbc4]'),
    (0x2f9b80,'ldr','r0, [r1]'),
    (0x2f9b88,'str','r0, [sp]'),
    (0x2f9ce4,'cmp','sl, #0x80'),
    (0x2f9ce8,'bne','#0x2f9df0'),
    (0x2f9d00,'cmp','r0, #1'),
    (0x2f9d04,'bls','#0x2f9df0'),
    (0x2f9d28,'ldr','r0, [r5, #0x370]'),
    (0x2f9d2c,'cmn','r0, #1'),
    (0x2f9d30,'beq','#0x2f9df0'),
    (0x2f9d3c,'tst','r0, #0x2000000'),
    (0x2f9d40,'beq','#0x2f9df0'),
    (0x2f9d70,'cmp','r0, sl'),
    (0x2f9d84,'bls','#0x2f9df0'),
    (0x2f9dac,'mov','r0, #0x3c'),
    (0x2f9db0,'bl','#0x18e8dc'),
    (0x2f9db4,'cmp','r0, #0'),
    (0x2f9db8,'ldreq','r3, [pc, #0x990]'),
    (0x2f9dbc,'streq','r3, [sp]'),
    (0x2f9dc0,'ldreq','r0, [r5, #0x3bc]'),
    (0x2f9dc4,'tsteq','r0, #0x20'),
    (0x2f9dc8,'bne','#0x2f9df0'),
    (0x2f9dcc,'ldrb','r0, [sp, #3]'),
    (0x2f9dd0,'ldrb','r2, [sp, #1]'),
    (0x2f9dd4,'ldrb','r1, [sp, #2]'),
    (0x2f9dd8,'and','r3, r3, #0xff'),
    (0x2f9ddc,'bl','#0x2f6070'),
]


def main():
    out=Path(sys.argv[1])
    if out.exists():raise SystemExit('refusing to replace evidence')
    im=Image()
    anchors=[]
    for pc,mnemonic,operands in ANCHORS:
        row=im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),(hex(pc),row)
        anchors.append(row)
    assert im.disasm(0x2f9db8,0x2f9dbc)[0]['literal']['u32']=='0x02018020'
    assert im.disasm(0x2f9b78,0x2f9b7c)[0]['literal']['u32']=='0x0085d4e4'
    assert im.u32(0x85d4e4)==0
    interior=im.branch_candidates([0x2f9db8,0x2f9dcc,0x2f9ddc])
    assert all(not rows for rows in interior.values())
    word=0x02018020
    fifo_bytes=word.to_bytes(4,'big')
    assert fifo_bytes==bytes.fromhex('02 01 80 20') and fifo_bytes[3]!=0x54
    result=dict(
        scope='Contiguous local path to 2f9ddc plus aligned direct-branch scan for three interior entries; not a global indirect-entry proof.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,interior_direct_branch_candidates=interior,
        initial_stack_word='0x00000000',selected_word=f'0x{word:08x}',
        selected_fifo_bytes=fifo_bytes.hex(' '),
        local_cases=[
            dict(helper_result='nonzero',selected='return before enqueue'),
            dict(helper_result='zero',object_3bc_bit_20='set',selected='return before enqueue'),
            dict(helper_result='zero',object_3bc_bit_20='clear',selected='call enqueue with 02 01 80 20; FIFO early filter/count still apply'),
        ],
        windows={
            'function_entry':im.disasm(0x2f9b70,0x2f9ba0),
            'gate_chain':im.disasm(0x2f9ce0,0x2f9df0),
            'fifo_filter':im.disasm(0x2f6070,0x2f6130),
            'parent_caller':im.disasm(0x2fbce0,0x2fbcf0),
        },
        limitations=[
            'Computed PC transfers and other non-direct entries into the middle of the block are not excluded.',
            'Calling 2f6070 does not guarantee an enqueue because its first-pair filter and count may reject the word.',
            'The conclusion concerns this local path, not every possible writer or FIFO source.',
        ],
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('2f9ddc local path: only fixed 02 01 80 20 reaches enqueue, not ...54')


if __name__=='__main__':main()
