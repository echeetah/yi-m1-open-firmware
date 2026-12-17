#!/usr/bin/env python3
"""Read-only audit of the fixed 0x1d00 descriptor and HTTP-installed callback."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


def anchor(im, address, mnemonic, operands):
    row = im.disasm(address, address+4)[0]
    assert (row['mnemonic'],row['operands']) == (mnemonic,operands),row
    return row


def main():
    dest=Path(sys.argv[1])
    if dest.exists(): raise SystemExit('refusing to replace evidence')
    im=Image()
    base=0xc09ccc58
    assert im.u32(0x61bb10+25*4)==base
    descriptor={
        'registry_index':25,
        'registry_word':im.span(0x61bb10+25*4,4),
        'id':im.span(base,4),
        'input_callback_414':im.span(base+0x414,4),
        'neighbor_callback_418':im.span(base+0x418,4),
        'callback_41c':im.span(base+0x41c,4),
        'http_argument_444':im.span(base+0x444,4),
    }
    assert [im.u32(a) for a in [base,base+0x414,base+0x418,base+0x41c,base+0x444]] == [
        0x1d00,0x186118,0x185bb0,0x185be8,0xf]
    saved_bytes=im.span(0xc09ccc50,3)
    assert im.read(0xc09ccc50,3)==bytes([1,4,3])
    anchors=[
        (0x185bd4,'ldr','r0, [pc, #0x6c0]'),
        (0x185bd8,'ldr','r2, [r0, #0x444]'),
        (0x185bdc,'ldr','r0, [pc, #0x6bc]'),
        (0x185be0,'mov','r1, #0'),
        (0x185be4,'b','#0x14911c'),
        (0x185bb8,'push','{r4, lr}'),
        (0x185bbc,'bl','#0x14d878'),
        (0x185bc0,'ldr','r4, [pc, #0x698]'),
        (0x185bc4,'bl','#0x148fe0'),
        (0x185bc8,'bl','#0x14d720'),
        (0x185bcc,'ldrb','r0, [r4, #2]'),
        (0x185bd0,'b','#0x12abec'),
        (0x148fe0,'ldrb','r0, [r4, #1]'),
        (0x148fe4,'mov','r1, #0xe5'),
        (0x12abec,'mov','r1, #0xe5'),
        (0x12abf0,'bl','#0x14d720'),
        (0x12abf8,'b','#0x14d88c'),
        (0x14d720,'push','{r1, lr}'),
        (0x14d724,'strb','r1, [sp, #1]'),
        (0x14d728,'bl','#0x14dc74'),
        (0x14d72c,'bl','#0x568fc'),
        (0x14dc74,'strb','r0, [sp]'),
        (0x568fc,'str','lr, [sp, #-4]!'),
        (0x56900,'ldrb','r1, [r0]'),
        (0x56904,'ldrb','r0, [r0, #1]'),
        (0x56908,'add','r0, r0, #0x14'),
        (0x56910,'bl','#0x4a194'),
        (0x4a194,'push','{r4, r5, lr}'),
        (0x4a1b8,'bl','#0x51e24'),
        (0x4a1cc,'bl','#0x1086c'),
        (0x1086c,'b','#0x13b70'),
        (0x14d88c,'push','{r1, lr}'),
        (0x14d890,'mov','r0, #1'),
        (0x14d894,'b','#0x14d880'),
        (0x149c20,'ldr','r0, [r6, #0x184]'),
        (0x149c24,'ldr','r2, [r0, #0x414]'),
        (0x149c2c,'blx','r2'),
    ]
    verified=[anchor(im,*a) for a in anchors]
    for address,value in [(0x185bd4,base),(0x185bdc,0x185bb8),
                          (0x185bc0,0xc09ccc50)]:
        assert im.disasm(address,address+4)[0]['literal']['u32']==f'0x{value:08x}'
    windows={
        'fixed_descriptor_loader':im.disasm(0x185bd4,0x185be8),
        'registered_callback':im.disasm(0x185bb8,0x185bd4),
        'callback_byte_helper':im.disasm(0x148fe0,0x148fec),
        'callback_shared_tail':im.disasm(0x12abec,0x12abfc),
        'two_byte_sender':im.disasm(0x14d720,0x14d73c),
        'two_byte_converter':im.disasm(0x568fc,0x5691c),
        'two_byte_destination':im.disasm(0x4a194,0x4a1d8),
        'destination_tail':im.disasm(0x1086c,0x10870)+im.disasm(0x13b70,0x13ba8),
        'refresh_tail':im.disasm(0x14d878,0x14d898),
        'input_callback_reader':im.disasm(0x149c20,0x149c30),
    }
    result=dict(scope='Fixed saved descriptor 0x1d00, its +0x444 value, and bounded direct 0x185bb8 callback route to 0x4a194; no live reachability or transitive side-effect proof.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                descriptor=descriptor,saved_neighbor_bytes=saved_bytes,
                verified_anchors=verified,windows=windows,
                local_arithmetic=dict(second_byte='0xe5',added='0x14',
                                      low_byte_result='0xf9',
                                      saved_first_byte_inputs=[4,3]),
                limitations=[
                    'The saved +0x444 word is 0x0f, but mutable RAM and the live value passed by 0x185bd4 are not measured.',
                    'The saved adjacent bytes are 1,4,3; runtime changes may alter the two first-byte inputs.',
                    'The callback can reach 0x4a194 with r0=0xf9 and a descriptor-derived first byte; this is not a GUI event +8=0x400d0/1 proof.',
                    '0x4a194 may call 0x1086c, and 0x14d88c has further callees; transitive and asynchronous effects are open.',
                    'The immediate input callback at descriptor+0x414 remains 0x186118 in saved data; its runtime registration and gates are separate.',
                ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('fixed descriptor and 0x185bb8 two-byte path anchored')


if __name__=='__main__':main()
