#!/usr/bin/env python3
"""Audit static reachability limits of the saved 0x85ca60 handler rows."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    hits = []
    for name, blob in im.blobs.items():
        for off in range(0, len(blob)-3, 4):
            value = struct.unpack_from('<I', blob, off)[0]
            if 0x85ca20 <= value < 0x85cb00:
                hits.append({'section': name, 'vma': f'0x{BASES[name]+off:08x}',
                             'value': f'0x{value:08x}'})
    assert hits == [{'section': 'text', 'vma': '0x002f7ca4',
                     'value': '0x0085ca58'}], hits

    checks = [
        (0x2f7b50, 0x2f7b54, 0x20, 0x85ca78),
        (0x2f7fb8, 0x2f7fc0, 0x38, 0x85ca90),
        (0x2f8188, 0x2f818c, 0x50, 0x85caa8),
        (0x2f82cc, 0x2f82d0, 0x50, 0x85caa8),
    ]
    mask_reads = []
    for load, read, offset, target in checks:
        l = im.disasm(load, load+4)[0]
        r = im.disasm(read, read+4)[0]
        assert l['literal']['u32'] == '0x0085ca58', l
        assert r['mnemonic'] == 'ldrh' and r['operands'].endswith(f'#0x{offset:x}]'), r
        assert 0x85ca58 + offset == target
        assert im.u32(target) == 0xffff
        mask_reads.append({'base_load': l, 'halfword_read': r,
                           'resolved_vma': f'0x{target:08x}',
                           'row_header': im.span(target, 4)})

    evidence = {
        'scope': 'Aligned exact saved words into [0x85ca20,0x85cb00) across the three trusted sections, plus four local row-mask reads. Excludes computed addresses, MOVW/MOVT synthesis, external registration and live calls.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'nearby_rodata': im.span(0x85ca20, 0xe0),
        'saved_aligned_pointer_hits': hits,
        'local_mask_reads': mask_reads,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print('one nearby saved pointer; four local mask reads')


if __name__ == '__main__':
    main()
