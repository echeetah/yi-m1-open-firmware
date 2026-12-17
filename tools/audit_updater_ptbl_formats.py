#!/usr/bin/env python3
"""Byte-bound assertions for updater PTBL origin and alternative file paths.

This reads canonical decoded sections and the saved IPL; it never executes target code.
"""
import hashlib
import json
from pathlib import Path
from trusted_image import Image, OPEN, ROOT, sha


def main():
    im=Image()
    assertions=[]
    def instruction(address, mnemonic, operands=None):
        row=im.disasm(address,address+4)[0]
        assert row['mnemonic']==mnemonic, row
        if operands is not None:
            assert row['operands']==operands, row
        assertions.append(dict(kind='instruction',address=row['vma'],bytes_hex=row['bytes_hex'],
                               mnemonic=mnemonic,operands=row['operands']))
    def literal(address, value):
        assert im.u32(address)==value
        assertions.append(dict(kind='literal',**im.span(address,4),value=f'0x{value:08x}'))
    def string(address, value):
        assert im.read(address,len(value)+1)==value+b'\0'
        assertions.append(dict(kind='string',**im.span(address,len(value)+1),value=value.decode()))

    # Driver-init dispatch and the low-level read into resident PTBL.
    for a,m,o in [
        (0x313280,'mov','r0, #0x63'),
        (0x313284,'bl','#0x2331fc'),
        (0x23322c,'bl','#0x2350d4'),
        (0x235108,'bl','#0x2358f0'),
        (0x235900,'ldr','r4, [pc, #0x528]'),
        (0x235904,'mov','r3, r4'),
        (0x235908,'mov','r2, #2'),
        (0x23590c,'mov','r1, #0'),
        (0x235910,'bl','#0x9c00'),
        (0x23591c,'mov','r0, r4'),
        (0x235924,'mov','r2, #0x3e8'),
        (0x235928,'mov','r1, #0x100'),
        (0x23592c,'bl','#0x23496c'),
        (0x9c14,'movne','r0, #0x20'),
        (0x9c18,'moveq','r0, #0x30'),
        (0x9c24,'stm','r4, {r0, r1}'),
        (0x9c40,'add','r3, r0, #0x200'),
        (0x9c48,'str','r3, [r4, #8]'),
        (0x9c4c,'cmp','r7, r6'),
        (0x235c18,'mov','r2, #2'),
        (0x235c20,'mov','r0, #1'),
        (0x235c24,'bl','#0x9c00'),
        (0x235c30,'mov','r1, r5'),
        (0x235c34,'mov','r0, r6'),
        (0x235c38,'mov','r2, #0x30c'),
        (0x235c3c,'bl','#0x18dbb0'),
    ]:
        instruction(a,m,o)
    literal(0x235e30,0xc1574840)

    # Two literal filenames feed adjacent file-task paths; the alternate
    # header decoder is a distinct content-format candidate.
    string(0x6b82e4,b'\\FIRMWARE.BIN')
    string(0x6b82f2,b'\\LENS_FW.lin')
    literal(0x154ab0,0x6b82e4)
    literal(0x154ab8,0x6b82f2)
    for a,m,o in [
        (0x1549cc,'ldr','ip, [pc, #0xdc]'),
        (0x1549fc,'b','#0x1549d0'),
        (0x1549dc,'bl','#0x24c6c'),
        (0x10fbfc,'beq','#0x10fcd8'),
        (0x10fc14,'bl','#0x10f250'),
        (0x10fc44,'bl','#0x10f250'),
    ]:
        instruction(a,m,o)

    ipl_path=ROOT/'agent-tasks/work/unpack_original/firmware.bin.2.IPL'
    ipl=ipl_path.read_bytes()
    assert len(ipl)==131072
    assert sha(ipl)=='3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4'
    assert all(ipl[:0x1000]==ipl[i:i+0x1000] for i in (0x1000,0x2000,0x3000))
    result=dict(status='pass',scope='static byte assertions; no runtime/BootROM execution',
                trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                source_ipl_sha256=sha(ipl),assertion_count=len(assertions)+2,
                assertions=assertions,ipl=dict(length=len(ipl),four_bootstrap_copies_equal=True))
    output=OPEN/'evidence/p1-ptbl-formats-audit-v2.json'
    if output.exists():raise FileExistsError(output)
    output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='pass',assertion_count=result['assertion_count'])))


if __name__=='__main__':
    main()
