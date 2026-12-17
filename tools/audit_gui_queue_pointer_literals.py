#!/usr/bin/env python3
"""Read-only aligned saved-pointer census for the GUI queue sender entry."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    targets = (0x126d88, 0x126d89)
    sections = {}
    for name, base in BASES.items():
        blob = im.blobs[name]
        hits = []
        for offset in range(0, len(blob) - 3, 4):
            word = struct.unpack_from('<I', blob, offset)[0]
            if word in targets:
                hits.append({'vma': f'0x{base + offset:08x}', 'value': f'0x{word:08x}',
                             'bytes_hex': blob[offset:offset+4].hex()})
        sections[name] = {'bytes_scanned': len(blob), 'aligned_words_scanned': len(blob)//4,
                          'pointer_hits': hits}
        assert not hits
    result = {
        'scope': 'Exact 32-bit little-endian aligned words 0x00126d88 and 0x00126d89 in three trusted decoded sections',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'targets': [f'0x{x:08x}' for x in targets], 'sections': sections,
        'limitations': [
            'No exact saved pointer is not a proof of no indirect call: pointers may be computed, relocated, constructed in RAM, or stored unaligned.',
            'This scans only the canonical decoded .text/.rodata/.data, not every possible module or live RAM.',
            'The target+1 variant is included only as an exact saved-word candidate; the GUI sender is decoded as A32.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('3 trusted sections; no aligned saved exact sender pointers 0x126d88/0x126d89')


if __name__ == '__main__':
    main()
