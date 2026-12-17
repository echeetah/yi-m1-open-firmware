#!/usr/bin/env python3
"""Read-only exact saved address references into two GUI code tables."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


RANGES = {
    'packet_type_to_gui_code': (0xc09b5750, 0xc09b5750 + 12*8),
    'gui_bridge_rows': (0xc09b08bc, 0xc09b08bc + 63*16),
}
ANCHORS = {
    0xed8ac: ('ldr', 'r0, [pc, #0xe8]', 0xc09b5750),
    0xed8b0: ('ldr', 'r5, [r0, #4]', None),
    0xed8c8: ('addne', 'r0, r0, #8', None),
    0x25f10: ('ldr', 'r4, [pc, #0x750]', 0xc09b08bc),
    0x25f80: ('add', 'r4, r4, #0x10', None),
    0x25f84: ('ldr', 'r1, [r4, #4]', None),
    0x25fb0: ('ldr', 'r0, [r4, #4]', None),
    0x25fb4: ('ldr', 'r1, [r4, #0xc]', None),
    0x25fb8: ('str', 'r0, [sp]', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    refs = {}
    for label, (lo, hi) in RANGES.items():
        sections = {}
        for name, base in BASES.items():
            blob = im.blobs[name]
            hits = []
            for off in range(0, len(blob)-3, 4):
                word = struct.unpack_from('<I', blob, off)[0]
                if lo <= word < hi:
                    hits.append({'vma': f'0x{base+off:08x}', 'value': f'0x{word:08x}',
                                 'bytes_hex': blob[off:off+4].hex()})
            sections[name] = {'aligned_words_scanned': len(blob)//4, 'hits': hits}
        refs[label] = {'address_range': [f'0x{lo:08x}', f'0x{hi:08x}'], 'sections': sections}
    assert [(x['vma'], x['value']) for x in refs['packet_type_to_gui_code']['sections']['text']['hits']] == [
        ('0x000ed99c', '0xc09b5750')]
    assert [(x['vma'], x['value']) for x in refs['gui_bridge_rows']['sections']['text']['hits']] == [
        ('0x00026668', '0xc09b08bc')]
    assert all(not info['hits'] for ref in refs.values() for name, info in ref['sections'].items() if name != 'text')
    anchors = []
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == f'0x{literal:08x}'
        anchors.append(row)
    result = {
        'scope': 'Exact aligned 32-bit saved addresses into two GUI code table ranges across canonical decoded sections',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'references': refs, 'local_reader_anchors': anchors,
        'limits': [
            'Only literal exact addresses within the specified table intervals were scanned; arithmetic, copies, aliases and RAM-built pointers are outside scope.',
            'The two shown consumers load fields and do not directly write table code fields in the anchored instructions; this is not an all-writers proof.',
            'The .data snapshot is not a measurement of runtime RAM.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('Two exact saved table-range pointers, both read by local consumers; no all-writers conclusion')


if __name__ == '__main__':
    main()
