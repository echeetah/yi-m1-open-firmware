#!/usr/bin/env python3
"""Read-only, bounded disassembly of NAND erase candidates before PTBL program."""
import json
from pathlib import Path
from trusted_image import Image, OPEN, sha


WINDOWS = [
    (0x67fc, 0x68c4),
    (0x68c4, 0x6948),
    (0x6948, 0x6bc4),
    (0x6e60, 0x6ee4),
    (0x6f80, 0x6fac),
    (0x6fac, 0x7098),
    (0xae70, 0xaf40),
]

ANCHORS = {
    0x84b8: ('bl', '#0x6e60'),
    0x8660: ('bl', '#0x6bc4'),
    0x88b8: ('bne', '#0x863c'),
    0xc1a4: ('bl', '#0x6bc4'),
    0x6bc4: ('push', '{r4, r5, lr}'),
    0x6c44: ('bl', '#0x6948'),
    0x69f8: ('mov', 'r1, #0x60'),
    0x6a04: ('strh', 'r1, [r4, #0x10]'),
    0x6a10: ('mov', 'r1, #0xd0'),
    0x6a18: ('strh', 'r1, [r4, #0x18]'),
    0x6ac4: ('strh', 'r1, [r4, #0x10]'),
    0x6adc: ('strh', 'r1, [r4, #0x1a]'),
    0x714c: ('strh', 'r0, [r6, #0x10]'),
    0x8184: ('strh', 'r0, [r5, #0x10]'),
    0x8814: ('strh', 'r0, [sl]'),
    0xb7b0: ('strh', 'r0, [r5, #0x10]'),
    0xbe18: ('strh', 'r1, [r4, #0x10]'),
}

TARGETS = [0x6948, 0x6bc4, 0x6e60, 0x7098, 0x10f940]


def main():
    image = Image()
    out = {
        'scope': 'static ARM disassembly only; firmware and device not executed',
        'trusted_manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'container_sha256': image.manifest['container_sha256'],
        'windows': [],
        'asserted_instructions': [],
    }
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        out['asserted_instructions'].append(row)
    out['direct_branch_candidates'] = image.branch_candidates(TARGETS)
    assert any(r['vma'] == '0x00006c44' for r in out['direct_branch_candidates']['0x00006948'])
    assert any(r['vma'] == '0x00008660' for r in out['direct_branch_candidates']['0x00006bc4'])
    assert any(r['vma'] == '0x0000c1a4' for r in out['direct_branch_candidates']['0x00006bc4'])
    assert any(r['vma'] == '0x000084b8' for r in out['direct_branch_candidates']['0x00006e60'])
    lines = []
    for start, end in WINDOWS:
        rows = image.disasm(start, end)
        out['windows'].append({'start': hex(start), 'end': hex(end), 'rows': rows})
        lines.append(f'\nRANGE 0x{start:08x}–0x{end:08x}')
        for row in rows:
            literal = row.get('literal', {})
            suffix = f" ; {literal.get('vma')}={literal.get('u32')}" if literal else ''
            lines.append(f"{row['vma']} {row['bytes_hex']} {row['mnemonic']:8} {row['operands']}{suffix}")
    dest = OPEN/'evidence/p1-first-erase-candidates'
    dest.mkdir(exist_ok=True)
    (dest/'trace.json').write_text(json.dumps(out, indent=2)+'\n')
    (dest/'disassembly.txt').write_text('\n'.join(lines)+'\n')
    print(json.dumps({'windows': len(WINDOWS), 'instructions': sum(len(w['rows']) for w in out['windows']),
                      'anchors': len(ANCHORS),
                      'direct_callers': {k: len(v) for k, v in out['direct_branch_candidates'].items()}}))


if __name__ == '__main__':
    main()
