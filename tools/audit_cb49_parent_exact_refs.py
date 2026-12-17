#!/usr/bin/env python3
"""Bounded exact-byte reference census for a candidate raw descriptor."""

import json
from pathlib import Path
import sys

from trusted_image import BASES, Image, sha


TARGETS = {
    'candidate_parent': 0xc09b16d8,
    'candidate_parent_guard_field': 0xc09b16e4,
    'candidate_child_one': 0xc09b1678,
    'candidate_child_late': 0xc09b25a8,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    result = {
        'scope': 'Exact little-endian 4-byte patterns at every byte offset of all canonical decoded sections; no inference about computed pointers',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'sections': {}, 'targets': {},
    }
    for name, blob in image.blobs.items():
        result['sections'][name] = dict(length=len(blob), sha256=sha(blob),
                                        base=f'0x{BASES[name]:08x}')
    for label, value in TARGETS.items():
        needle = value.to_bytes(4, 'little')
        refs = []
        for name, blob in image.blobs.items():
            start = 0
            while True:
                off = blob.find(needle, start)
                if off < 0:
                    break
                refs.append(dict(section=name, offset=f'0x{off:08x}',
                                 address=f'0x{BASES[name] + off:08x}',
                                 aligned=(off % 4 == 0)))
                start = off + 1
        result['targets'][label] = dict(value=f'0x{value:08x}', references=refs)
    assert not result['targets']['candidate_parent']['references']
    assert not result['targets']['candidate_parent_guard_field']['references']
    assert result['targets']['candidate_child_one']['references']
    assert result['targets']['candidate_child_late']['references']
    result['interpretation'] = ('No exact saved pointer to the parent or its guard field in the three sections; '
                                'child pointers are positive controls. Computed and runtime pointers are not excluded.')
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('3 decoded sections scanned; parent exact references 0, child controls positive')


if __name__ == '__main__':
    main()
