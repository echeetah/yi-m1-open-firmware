#!/usr/bin/env python3
"""Read-only saved .data descriptor/table graph census for cb49."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


def inside(value, base, length):
    return base <= value < base + length


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    data = image.blobs['data']
    db = BASES['data']
    rb = BASES['rodata']
    descriptors = []
    for offset in range(0, len(data) - 28, 4):
        address = db + offset
        flags, table, guard, count = (struct.unpack_from('<I', data, offset + delta)[0]
                                      for delta in (0, 8, 12, 24))
        if flags >> 28 not in (1, 15) or not 1 <= count <= 64:
            continue
        if not inside(table, rb, len(image.blobs['rodata'])):
            continue
        if table + 12 * count > rb + len(image.blobs['rodata']):
            continue
        children = []
        for index in range(count):
            child = image.u32(table + 12 * index + 8)
            if inside(child, db, len(data) - 28):
                child_flags = image.u32(child)
                child_count = image.u32(child + 24)
                child_guard = image.u32(child + 12)
                child_word = image.u32(child + 20)
                children.append(dict(index=index, pointer=f'0x{child:08x}',
                                     flags=f'0x{child_flags:08x}',
                                     high_nibble=child_flags >> 28,
                                     count=child_count,
                                     byte_pointer=f'0x{child_guard:08x}',
                                     saved_word_0x14=f'0x{child_word:08x}'))
        descriptors.append(dict(address=f'0x{address:08x}',
                                flags=f'0x{flags:08x}',
                                table=f'0x{table:08x}',
                                byte_pointer=f'0x{guard:08x}',
                                count=count, children=children))
    target = '0xc09b25a8'
    parents_late = [dict(parent=d['address'], index=c['index'],
                         byte_pointer=d['byte_pointer'], count=d['count'])
                    for d in descriptors for c in d['children'] if c['pointer'] == target]
    index1_branches = [dict(parent=d['address'], parent_byte_pointer=d['byte_pointer'],
                            parent_count=d['count'], child=c)
                       for d in descriptors for c in d['children']
                       if c['index'] == 1 and c['high_nibble'] in (1, 15)]
    assert parents_late == [dict(parent='0xc09b16d8', index=2,
                                 byte_pointer='0x00000000', count=3)]
    assert len(index1_branches) == 14
    assert any(x['parent'] == '0xc09b11f8' and x['parent_byte_pointer'] != '0x00000000'
               for x in index1_branches)
    result = {
        'scope': 'Aligned .data candidate objects with flags high nibble 1/F, rodata table pointer +8, and count +0x18 in 1..64; saved pointers only',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'candidate_descriptor_count': len(descriptors),
        'parents_selecting_c09b25a8': parents_late,
        'index1_one_or_f_branch_count': len(index1_branches),
        'index1_one_or_f_branches': index1_branches,
        'limitations': [
            'This is a syntactic saved-table census, not an exhaustive runtime descriptor or provenance analysis.',
            'A zero saved guard pointer may be populated in RAM; nonzero saved pointers do not prove bytes or callback delivery.',
            'Computed, copied, mutated, or non-aligned objects and non-A32 paths are not excluded.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(descriptors)} candidate descriptors; {len(index1_branches)} index-1 branches; one saved parent of c09b25a8')


if __name__ == '__main__':
    main()
