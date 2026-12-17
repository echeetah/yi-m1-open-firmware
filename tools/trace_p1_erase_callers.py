#!/usr/bin/env python3
"""Read-only bounded context for all direct callers of NAND erase helpers."""
import json
from trusted_image import Image, OPEN, sha

WINDOWS = [
    (0x6d90, 0x6dc8), (0x7208, 0x7240), (0x7448, 0x7490),
    (0x7fec, 0x8030), (0x8280, 0x82b8), (0x8640, 0x8670),
    (0xaa28, 0xaa70), (0xc190, 0xc1c0), (0xc508, 0xc540),
    (0xce8c, 0xcec0),
]

def main():
    image = Image()
    out = {'scope': 'static caller context; no target or device execution',
           'trusted_manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
           'source_firmware_sha256': image.manifest['container_sha256'],
           'windows': []}
    lines = []
    for start, end in WINDOWS:
        rows = image.disasm(start, end)
        out['windows'].append({'start': hex(start), 'end': hex(end), 'rows': rows})
        lines.append(f'\nRANGE 0x{start:08x}–0x{end:08x}')
        for row in rows:
            lit = row.get('literal', {})
            suffix = f" ; {lit.get('vma')}={lit.get('u32')}" if lit else ''
            lines.append(f"{row['vma']} {row['bytes_hex']} {row['mnemonic']:8} {row['operands']}{suffix}")
    dest = OPEN/'evidence/p1-first-erase-callers'
    dest.mkdir(exist_ok=True)
    (dest/'trace.json').write_text(json.dumps(out, indent=2)+'\n')
    (dest/'disassembly.txt').write_text('\n'.join(lines)+'\n')
    print(json.dumps({'windows': len(WINDOWS), 'instructions': sum(len(w['rows']) for w in out['windows'])}))

if __name__ == '__main__':
    main()
