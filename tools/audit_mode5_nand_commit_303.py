#!/usr/bin/env python3
"""Read-only bounded audit of c234's post-program success and map handoff."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xc23c: ('ldr', 'r4, [pc, #0x310]', '0xc14de480'),
    0xc2e0: ('and', 'r0, r0, #0xf0', None),
    0xc338: ('strb', 'r1, [r0, #0x202]', None),
    0xc340: ('strb', 'r3, [r0, #0x203]', None),
    0xc354: ('moveq', 'r0, #0xdd', None),
    0xc358: ('movne', 'r0, #0x59', None),
    0xc35c: ('strb', 'r0, [r1, #0x200]', None),
    0xc360: ('ldr', 'r2, [pc, #-0x2e4]', '0xc14deddc'),
    0xc368: ('ldrh', 'r3, [r0, r2]', None),
    0xc36c: ('strh', 'r3, [sp, #0xe]', None),
    0xc3b8: ('cmp', 'r6, #0', None),
    0xc3bc: ('bne', '#0xc3fc', None),
    0xc3c4: ('ldrh', 'r1, [sp, #0xe]', None),
    0xc3c8: ('cmp', 'r1, r0', None),
    0xc3d4: ('blne', '#0x6c5c', None),
    0xc3dc: ('ldr', 'r1, [pc, #-0x360]', '0xc14deddc'),
    0xc3e4: ('strh', 'sb, [r0]', None),
    0xc3ec: ('str', 'r0, [r4, #0x928]', None),
    0xc3f0: ('bl', '#0x6088', None),
    0xc3f4: ('mov', 'r0, #0', None),
    0xc3f8: ('b', '#0xc54c', None),
    0xc438: ('mov', 'r2, #0x200', None),
    0xc44c: ('bl', '#0x18dbb0', None),
    0xc48c: ('strh', 'r0, [r7, #0x10]', None),
    0xc4c8: ('bl', '#0x61d4', None),
    0xc4cc: ('mov', 'r0, #0x70', None),
    0xc4d4: ('strh', 'r0, [r7, #0x10]', None),
    0xc514: ('ldrh', 'r0, [r7, #8]', None),
    0xc518: ('ands', 'r0, r0, #1', None),
    0xc51c: ('beq', '#0xc3b4', None),
    0xc528: ('bl', '#0x6bc4', None),
    0xc540: ('bls', '#0xc378', None),
    0xc544: ('bl', '#0x6088', None),
    0xc548: ('mov', 'r0, #1', None),
    0x61e4: ('and', 'r0, r0, #3', None),
    0x61ec: ('popeq', '{r4, r5, r6, pc}', None),
    0x6218: ('bl', '#0x613c', None),
    0x6234: ('add', 'r0, r6, #0x208', None),
    0x6238: ('bl', '#0x613c', None),
    0x62a4: ('add', 'r0, r6, #0x410', None),
    0x62a8: ('bl', '#0x613c', None),
    0x6310: ('ldr', 'r0, [pc, #0xc14]', '0x00000618'),
    0x6314: ('add', 'r0, r6, r0', None),
    0x6318: ('bl', '#0x613c', None),
    0x613c: ('mov', 'r2, #0x208', None),
    0x6148: ('b', '#0x5f34', None),
    0x5f34: ('push', '{r0, r1, r4, r5, r6, lr}', None),
    0x5f98: ('ldr', 'r1, [pc, #0xf44]', '0x2180101c'),
    0x5f9c: ('mov', 'r0, #0x16', None),
    0x5fa0: ('bl', '#0x233fdc', None),
    0x5fa4: ('pop', '{r0, r1, r4, r5, r6, pc}', None),
    0x233ff8: ('bl', '#0x233ee4', None),
    0x233ffc: ('cmp', 'r0, #0', None),
    0x234000: ('movne', 'r0, #1', None),
    0x234004: ('bne', '#0x234124', None),
    0x234084: ('bl', '#0x23552c', None),
    0x6088: ('ldr', 'r0, [pc, #0xe70]', '0x21801000'),
    0x6094: ('strh', 'r1, [r0]', None),
    0x60a0: ('strh', 'r1, [r0, #0xe]', None),
    0x60b0: ('strh', 'r1, [r0, #0xe]', None),
    0x60b8: ('strb', 'r0, [ip]', None),
    0x60bc: ('bx', 'lr', None),
    0x6ccc: ('strh', 'r0, [r4, #0x10]', None),
    0x6cfc: ('strh', 'r0, [r4, #0x18]', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    rows = {}
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == literal, (hex(pc), row)
        rows[hex(pc)] = row
    assert 0x1cc < 0x200
    assert [0, 0x208, 0x410, 0x618] == [i * 0x208 for i in range(4)]
    assert all(0x200 + k < 0x208 for k in (0, 2, 3))
    result = {
        'scope': 'conditional c234 success after NAND program, OOB tag and volatile map update',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'conditional_flow': [
            'c338/c340/c35c place logical identity and marker in the first 0x208-byte page-buffer chunk spare area.',
            'c2e0 clears low controller flag bits initially, but intervening calls can affect them; 61d4 has an early return if low bits equal 3.',
            'If low bits do not equal 3, 61d4 calls 613c for four 0x208-byte chunks; 613c reaches 5f34, which passes buffer and FIFO address to 233fdc.',
            '5f34 saves and restores its incoming r0 around 233fdc, discarding the transport return; 233fdc itself has an early nonzero return if 233ee4 rejects the request.',
            'c514/c518/c51c take status-bit-0-clear branch to c3b4; the opposite branch goes to 6bc4 and possible retry/failure.',
            'At c3d4 an old mapped block may be erased. Its return value is not tested before c3e4 updates the RAM map.',
            'c3e4 updates halfword in c14deddc; c3ec clears pending row; 6088 only resets controller/MMIO state; c3f4 returns zero.',
        ],
        'limits': [
            'The 233fdc transport and NAND controller completion are not established here; commands and status-bit test do not prove physical commit or durable data after power loss.',
            'OOB logical-identity bytes are candidate persistent mapping metadata, but no cold-boot reconstruction from them is established here.',
            'The RAM-map store is volatile; neither its write nor zero API return proves cold-boot recovery.',
            'The old-block erase result is ignored on this branch; controller status and runtime map values are not observed.',
            'No camera operation, firmware execution or NAND command was performed by the auditor.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
