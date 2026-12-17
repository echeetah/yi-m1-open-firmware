#!/usr/bin/env python3
"""Read-only A32 MOVW/MOVT candidate census near the 0x85ca60 table."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


def imm16(word):
    return (((word >> 16) & 0xf) << 12) | (word & 0xfff)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    hits = []
    blob = im.blobs['text']
    for off in range(0, len(blob)-3, 4):
        w = struct.unpack_from('<I', blob, off)[0]
        op = w & 0x0ff00000
        if op not in (0x03000000, 0x03400000):
            continue
        immediate = imm16(w)
        if (op == 0x03000000 and 0xca20 <= immediate < 0xcb00) or \
           (op == 0x03400000 and immediate == 0x85):
            a = BASES['text']+off
            row = im.disasm(a, a+4)[0]
            expect = 'movw' if op == 0x03000000 else 'movt'
            assert row['mnemonic'] == expect, row
            hits.append({'kind': expect, 'imm16': f'0x{immediate:04x}',
                         'instruction': row})
    result = {
        'scope': 'A32 encodings in the entire trusted .text section for MOVW low 0xca20..0xcaff or MOVT high 0x0085. Raw instruction census includes possible literal-pool false positives; excludes other address construction and untrusted sections.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'hits': hits,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(hits)} A32 MOVW/MOVT candidates')


if __name__ == '__main__':
    main()
