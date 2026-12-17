#!/usr/bin/env python3
"""Exact-byte checks for PTBL startup, conditional remap, and file-format boundaries."""
import json
from pathlib import Path

from trusted_image import Image, OPEN, ROOT, sha


def main():
    im = Image()
    expected = {
        0x3131f8: ('push', '{r1, r2, lr}'),
        0x313204: ('bls', '#0x313210'),
        0x31320c: ('bne', '#0x313214'),
        0x313210: ('mov', 'r0, #0x16'),
        0x313240: ('beq', '#0x313280'),
        0x313280: ('mov', 'r0, #0x63'),
        0x313284: ('bl', '#0x2331fc'),
        0x23320c: ('bl', '#0x233f60'),
        0x233224: ('mvnne', 'r4, #2'),
        0x23322c: ('bl', '#0x2350d4'),
        0x2350e0: ('bl', '#0x23390c'),
        0x2350f0: ('bl', '#0x234174'),
        0x235108: ('bl', '#0x2358f0'),
        0x2358f4: ('bl', '#0xaa7c'),
        0x2358fc: ('bne', '#0x23593c'),
        0x235900: ('ldr', 'r4, [pc, #0x528]'),
        0x235904: ('mov', 'r3, r4'),
        0x235908: ('mov', 'r2, #2'),
        0x23590c: ('mov', 'r1, #0'),
        0x235910: ('bl', '#0x9c00'),
        0x235918: ('bne', '#0x23593c'),
        0x23592c: ('bl', '#0x23496c'),
        0x235be0: ('ldr', 'r6, [pc, #0x248]'),
        0x235be8: ('beq', '#0x235c14'),
        0x235bf0: ('beq', '#0x235c44'),
        0x235bf8: ('blo', '#0x235c0c'),
        0x235bfc: ('beq', '#0x235c60'),
        0x235c64: ('mov', 'r0, r6'),
        0x235c68: ('bl', '#0x234b88'),
        0x235c70: ('blt', '#0x235c0c'),
        0x235c74: ('mov', 'r3, r6'),
        0x235c78: ('mov', 'r2, #2'),
        0x235c7c: ('mov', 'r1, #0'),
        0x235c80: ('mov', 'r0, #1'),
        0x235c84: ('bl', '#0x9c00'),
        0x235c90: ('mov', 'r0, r6'),
        0x235ca0: ('bl', '#0x23496c'),
        0x234b90: ('ldr', 'r3, [pc, #0xc8]'),
        0x234ba0: ('cmp', 'r6, #0x20'),
        0x234ba8: ('ldm', 'r1, {r3, ip}'),
        0x234bac: ('cmp', 'r3, ip'),
        0x234bd0: ('cmp', 'r5, r3'),
        0x234be4: ('cmp', 'r5, ip'),
        0x234c20: ('str', 'ip, [r4, r0, lsl #3]'),
        0x234c30: ('str', 'r3, [r0, r4]!'),
        0x234c3c: ('str', 'r3, [r2, #8]'),
        0x234c40: ('str', 'r1, [r0, #8]'),
        0x1549cc: ('ldr', 'ip, [pc, #0xdc]'),
        0x1549f8: ('ldr', 'ip, [pc, #0xb8]'),
        0x10fc14: ('bl', '#0x10f250'),
        0x10fc44: ('bl', '#0x10f250'),
    }
    checked=[]
    for address,(mnemonic,operands) in expected.items():
        row=im.disasm(address,address+4)[0]
        assert (row['mnemonic'],row['operands'])==(mnemonic,operands),row
        checked.append(dict(vma=row['vma'],bytes_hex=row['bytes_hex'],mnemonic=mnemonic,operands=operands))
    assert im.u32(0x235e30)==0xc1574840
    assert im.u32(0x234c60)==0x49455040
    assert im.string(0x6b82e4)=='\\FIRMWARE.BIN'
    assert im.string(0x6b82f2)=='\\LENS_FW.lin'
    ipl=(ROOT/'agent-tasks/work/unpack_original/firmware.bin.2.IPL').read_bytes()
    assert len(ipl)==0x20000
    assert all(ipl[:0x1000]==ipl[i:i+0x1000] for i in (0x1000,0x2000,0x3000))
    result=dict(status='pass',scope='targeted canonical-byte checks, not target execution',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                ipl_sha256=sha(ipl),assertion_count=len(checked)+6,
                assertions=checked,ipl_first_four_4k_equal=True)
    out=OPEN/'evidence/ptbl-boot-gates-audit.json'
    if out.exists():raise FileExistsError(out)
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='pass',assertion_count=result['assertion_count'])))


if __name__=='__main__':
    main()
