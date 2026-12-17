#!/usr/bin/env python3
"""Read-only aligned-word scan for pointers into seven GUI/queue code intervals."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


INTERVALS = {
    'raw_queue_0x32364c': (0x32364c, 0x3236b8),
    'raw_queue_0x3224d0_bounded': (0x3224d0, 0x3228d0),
    'enqueue_0x253b4': (0x253b4, 0x2547c),
    'gui_dispatch_0x14e3ac': (0x14e3ac, 0x14e4b8),
    'manager_0x1499bc': (0x1499bc, 0x149c34),
    'dialog_callback_0x186118': (0x186118, 0x1862fc),
    'manager_tail_0x149c20': (0x149c20, 0x149c34),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    totals = {}
    for section in ('rodata', 'data'):
        blob = im.blobs[section]
        totals[section] = len(blob)//4
        for i, (value,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
            matched = [label for label, (lo,hi) in INTERVALS.items() if lo <= value < hi]
            if not matched:
                continue
            location = BASES[section]+4*i
            row = {
                'carrier': im.span(location,4),
                'word': f'0x{value:08x}',
                'value_alignment': value%4,
                'intervals': matched,
                'carrier_context_32_bytes': im.span(location-16,32),
            }
            rows.append(row)
    aligned = [r for r in rows if r['value_alignment']==0]
    assert [(r['carrier']['vma'],r['word']) for r in aligned] == [
        ('0xc09bbfd0','0x001499bc'), ('0xc09cd06c','0x00186118')]
    assert im.u32(0xc09bbfd4) == 0x149c34  # adjacent initializer entry, outside manager body
    assert all(r['carrier']['section']=='data' for r in aligned)
    result = {
        'scope':'Every aligned four-byte carrier in saved .rodata/.data whose value falls within seven declared code intervals; value alignment and raw neighboring bytes retained. Not an xref graph or runtime pointer census.',
        'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'intervals':{k:[f'0x{a:08x}',f'0x{b:08x}'] for k,(a,b) in INTERVALS.items()},
        'aligned_words_examined':totals,
        'hits':rows,
        'aligned_a32_value_hits':aligned,
        'positive_initializer_neighbor':im.span(0xc09bbfd4,4),
        'body_boundary_anchors':{
            'enqueue_next_entry':im.disasm(0x25474,0x25480),
            'manager_next_entry':im.disasm(0x149c20,0x149c3c),
            'dialog_next_entry':im.disasm(0x1862f4,0x186308),
            'raw_queue_next_entry':im.disasm(0x3236b0,0x3236c0),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{sum(totals.values())} aligned words, {len(rows)} interval hits, {len(aligned)} aligned A32 values')


if __name__ == '__main__':
    main()
