#!/usr/bin/env python3
"""Bounded static ARM branch and aligned data-pointer cross-references."""
import json
import struct
from pathlib import Path
from trusted_image import Image, BASES, sha

TARGETS = (0x185f70, 0x186000, 0x186118, 0x185bb0, 0x185bd4,
           0x185edc, 0x14911c, 0x14fe54, 0x3fd778, 0x3fd764, 0x147db4,
           0x1499bc, 0x1dc18, 0x14b5a4, 0x164cb4)
FIELD_OFFSETS = (0x414, 0x418, 0x41c, 0x42c, 0x444)
RAM_TARGETS = (0xc140116c, 0xc14038e4, 0xc14c8e00,
               0xc09cd0a8, 0xc15579d8, 0xc09ccc58)

def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    im = Image()
    refs = {f'0x{target:08x}': [] for target in TARGETS}
    for section in ('rodata', 'data'):
        blob = im.blobs[section]
        for offset in range(0, len(blob) - 3, 4):
            value = struct.unpack_from('<I', blob, offset)[0]
            key = f'0x{value:08x}'
            if key in refs:
                refs[key].append(im.span(BASES[section] + offset, 4))
    fields = {f'0x{offset:x}': [] for offset in FIELD_OFFSETS}
    ram_literals = {f'0x{target:08x}': [] for target in RAM_TARGETS}
    text = im.blobs['text']
    for offset in range(0, len(text) - 3, 4):
        word = struct.unpack_from('<I', text, offset)[0]
        ram_key = f'0x{word:08x}'
        if ram_key in ram_literals:
            ram_literals[ram_key].append(im.span(BASES['text'] + offset, 4))
        # ARM single data transfer, immediate positive offset, load.
        if word & 0x0f900000 != 0x05900000:
            continue
        key = f'0x{word & 0xfff:x}'
        if key in fields:
            fields[key].append(im.span(BASES['text'] + offset, 4))
    out = dict(scope='aligned pointers in rodata/data, encoded ARM branches and immediate LDR fields in text; candidates, not reachability',
               trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
               tool_sha256=sha(Path(__file__).read_bytes()), pointers=refs, field_loads=fields,
               ram_literals=ram_literals,
               branches=im.branch_candidates(TARGETS))
    a.output.write_text(json.dumps(out, indent=2) + '\n')
    print(json.dumps(dict(targets={k: {'pointers': len(refs[k]), 'branches': len(out['branches'][k])} for k in refs},
                          field_load_counts={k: len(v) for k,v in fields.items()},
                          ram_literal_counts={k: len(v) for k,v in ram_literals.items()})))

if __name__ == '__main__':
    main()
