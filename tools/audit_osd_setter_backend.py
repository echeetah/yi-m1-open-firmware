#!/usr/bin/env python3
"""Bounded, read-only A32 audit of the OSD setter's MMIO frontier."""
import hashlib
import json
from pathlib import Path

from trusted_image import Image

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'evidence/osd-setter-backend-v1.json'

# Stable opcode anchors, transcribed from the trusted .text image. The script
# checks raw bytes as well as decoding branch and literal targets independently.
OPS = {
    0x215314: '050054e1', 0x215318: '0100001a', 0x215320: '2200001a',
    0x215324: '070004e2', 0x21532c: '810080e1', 0x215330: '0000e0e1',
    0x215334: '774010e2', 0x215388: '0a00a003', 0x21538c: '141a000b',
    0x215394: '321900eb', 0x21539c: 'e61800eb', 0x2153a0: '00219fe5',
    0x2153a4: '000092e5', 0x2153a8: '0110e0e3', 0x2153ac: '5d01feeb',
    0x21b48c: '30402de9', 0x21b490: '8c579fe5', 0x21b4cc: '58001fe5',
    0x21b4e8: 'd03080e5', 0x21b4f8: '802080e5', 0x21b508: 'a01080e5',
    0x21b510: '001080e5', 0x21b520: 'c01180e5',
    0x21b86c: '06ffffeb', 0x21b878: '77fdffeb', 0x21b8e4: '080000eb',
    0x21b73c: '13402de9', 0x21b754: '73ffffeb', 0x21b79c: '61ffffeb',
    0x21b7b4: '540000eb', 0x21b7bc: '90fdffeb',
    0x21ae44: 'ec359fe5', 0x21ae54: '000083e5',
    0x21ae94: '9c359fe5', 0x21aea4: '000083e5',
    0x21b90c: 'd8141fe5', 0x21b910: '000081e5',
    0x21bbe4: '5c109fe5', 0x21bbf4: '082081e5', 0x21bc1c: '00008195',
    0x21a148: '84139fe5', 0x21a14c: '000091e5',
    0x21b5d0: '58569fe5', 0x21b5f4: '38169f05', 0x21b604: '00008105',
    0x195960: '07000010', 0x195964: '14008515',
}

BRANCHES = {
    0x215318: 0x215324, 0x215320: 0x2153b0,
    0x21538c: 0x21bbe4, 0x215394: 0x21b864,
    0x21539c: 0x21b73c, 0x2153ac: 0x195928,
    0x21b86c: 0x21b48c, 0x21b878: 0x21ae5c,
    0x21b8e4: 0x21b90c, 0x21b754: 0x21b528,
    0x21b79c: 0x21b528, 0x21b7b4: 0x21b90c,
    0x21b7bc: 0x21ae04,
}

LITERALS = {
    0x2153a0: 0xc1459b10, 0x21b490: 0x30190004,
    0x21b4cc: 0x30002070, 0x21ae44: 0x30190014,
    0x21ae94: 0x30190014, 0x21b90c: 0x30190000,
    0x21bbe4: 0x30190054, 0x21a148: 0x30190000,
    0x21b5d0: 0xc1573aa0, 0x21b5f4: 0x30190360,
}


def branch_target(pc, word):
    assert word & 0x0e000000 == 0x0a000000
    imm = word & 0x00ffffff
    if imm & 0x800000:
        imm -= 0x1000000
    return (pc + 8 + imm * 4) & 0xffffffff


def literal_target(pc, word):
    assert word & 0x0c000000 == 0x04000000
    assert word & 0x02000000 == 0  # immediate offset
    assert word & 0x001f0000 == 0x001f0000  # load, PC base
    delta = word & 0xfff
    return pc + 8 + (delta if word & 0x00800000 else -delta)


def mask_to_backend(m):
    return (~((m & 7) | ((m & 0x38) << 1))) & 0x77


def main():
    if OUT.exists():
        raise SystemExit('refusing to replace prior evidence')
    image = Image()  # validates each trusted section against MANIFEST.json
    anchors = []
    for pc, expected in sorted(OPS.items()):
        row = image.disasm(pc, pc + 4)[0]
        assert row['bytes_hex'] == expected, hex(pc)
        word = image.u32(pc)
        if pc in BRANCHES:
            assert branch_target(pc, word) == BRANCHES[pc], hex(pc)
        if pc in LITERALS:
            literal_pc = literal_target(pc, word)
            assert image.u32(literal_pc) == LITERALS[pc], hex(pc)
        anchors.append({k: row[k] for k in ('vma', 'bytes_hex', 'mnemonic', 'operands')})
    assert len(anchors) == len(OPS) == 47
    assert mask_to_backend(0) == 0x77
    assert mask_to_backend(0x3f) == 0
    assert mask_to_backend(0x40) == 0x77
    assert mask_to_backend(0x7f) == 0
    # This checks the six effective input bits; bit 6 has no effect here.
    assert all(mask_to_backend(m) == mask_to_backend(m | 0x40) for m in range(64))
    base = LITERALS[0x21b4cc]
    output = {
        'scope': 'read-only static A32 bytes; no firmware execution or device I/O',
        'source_manifest_sha256': hashlib.sha256((image.directory / 'MANIFEST.json').read_bytes()).hexdigest(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'anchor_count': len(anchors), 'anchors': anchors,
        'direct_branch_targets': {f'0x{k:08x}': f'0x{v:08x}' for k, v in BRANCHES.items()},
        'pc_literal_values': {f'0x{k:08x}': f'0x{v:08x}' for k, v in LITERALS.items()},
        'mmio_registers': {
            'preparation_from_0x21b48c': [f'0x{base+x:08x}' for x in (0xd0, 0x80, 0xa0, 0, 0x1c0)],
            'main_writes': ['0x30190000', '0x30190014'],
            'conditional_writes': ['0x3019005c', '0x30190054', '0x30190360'],
        },
        'backend_mask_examples': {f'0x{x:02x}': f'0x{mask_to_backend(x):02x}' for x in (0, 1, 0x08, 0x3f, 0x40, 0x7f)},
        'caveat': 'MMIO writes are conditional on reaching 0x215324 and may have further device-state effects; register semantics and HDMI frames are not observed.',
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(output, indent=2, ensure_ascii=False) + '\n')
    print(f'verified {len(anchors)} anchors; wrote {OUT}')


if __name__ == '__main__':
    main()
