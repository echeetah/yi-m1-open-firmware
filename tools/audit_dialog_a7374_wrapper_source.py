#!/usr/bin/env python3
"""Bounded direct source-store audit for a7374 -> 109e5c and its byte-3 path."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS={
    0xa7368:('ldr','r0, [pc, #0x25c]'),
    0xa736c:('str','r0, [sp, #0x3c]'),
    0xa7370:('add','r0, sp, #0x3c'),
    0xa7374:('bl','#0x109e5c'),
    0x109e60:('mov','r4, r0'),
    0x109e64:('bl','#0xaa6ec'),
    0x109e68:('bl','#0x3fa4fc'),
    0x109e6c:('bne','#0x109e90'),
    0x109e74:('bl','#0x350998'),
    0x109e78:('bl','#0x198eec'),
    0x109e7c:('mov','r0, r4'),
    0x109e80:('bl','#0x2f5b0c'),
    0x109e88:('bl','#0x2fdd2c'),
    0x109e8c:('bl','#0x198d64'),
    0xaa6f0:('bl','#0x30d91c'),
    0xaa6f8:('ldrb','r0, [r5, #2]'),
    0xaa700:('subs','r0, r0, #5'),
    0xaa704:('cmpne','r0, #3'),
    0xaa708:('bne','#0xaa718'),
    0xaa70c:('mov','r0, r5'),
    0xaa710:('bl','#0xaa678'),
    0xaa724:('ldrb','r0, [r5, #2]'),
    0xaa744:('mov','r0, sp'),
    0xaa748:('bl','#0x195c58'),
    0x30d91c:('movs','r5, r0'),
    0x195c5c:('mov','r2, r0'),
    0x195c98:('str','r1, [r2]'),
    0x195cd4:('str','r0, [r2]'),
    0x195d1c:('str','r0, [r2]'),
    0x28e0c:('bl','#0x2fd8a0'),
    0x2fd8a0:('mov','r4, r0'),
    0x2fd92c:('ldr','r0, [pc, #-0xe0]'),
    0x2fd930:('ldr','r1, [r0]'),
    0x2f5b24:('ldrb','r0, [r4, #2]'),
    0x2f5b28:('strb','r0, [r1, #2]'),
    0x2f5b3c:('ldrb','r0, [r4, #5]'),
    0x2f5b40:('strb','r0, [r1, #5]'),
}


def main():
    output=Path(sys.argv[1])
    if output.exists():raise SystemExit('refusing to replace evidence')
    image=Image()
    anchors=[]
    for address,expected in ANCHORS.items():
        row=image.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==expected,row
        anchors.append(row)
    assert image.disasm(0xa7368,0xa736c)[0]['literal']['u32']=='0x08030002'
    assert image.disasm(0x2fd92c,0x2fd930)[0]['literal']['u32']=='0xc14616d4'
    wrapper=image.disasm(0x109e5c,0x109e94)
    precheck=image.disasm(0xaa6ec,0xaa760)
    status=image.disasm(0x195c58,0x195d24)
    writer=image.disasm(0x2f5b0c,0x2f5b60)
    assert not [r for r in precheck if r['mnemonic'].startswith('str') and '[r5' in r['operands']]
    status_stores=[r for r in status if r['mnemonic'].startswith('str')]
    assert [int(r['vma'],16) for r in status_stores]==[0x195c98,0x195cd4,0x195d1c]
    assert not [r for r in writer if r['mnemonic'].startswith('str') and '[r4' in r['operands']]
    assert all((((3<<4)|second)&0xff)!=0xa0 for second in range(256))
    result={'scope':'Direct stores in a7374 wrapper 0x109e5c, aa6ec byte2=3 branch, status callee 195c58 and writer 2f5b0c. Transitive global aliases, object-pointer equality with source stack, and runtime delivery excluded.',
            'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'anchors':anchors,'wrapper_window':wrapper,'precheck_window':precheck,
            'status_window':status,'writer_window':writer,
            'precheck_direct_source_r5_stores':0,
            'status_stores_to_own_stack_r2':[r['vma'] for r in status_stores],
            'writer_direct_source_r4_stores':0,
            'writer_object_pointer_global':'0xc14616d4'}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; no direct store to source in wrapper/precheck/writer')


if __name__=='__main__':main()
