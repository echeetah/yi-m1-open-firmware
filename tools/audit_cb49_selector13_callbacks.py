#!/usr/bin/env python3
"""Read-only saved callback census for cb49 F-branch children."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x3a92c: ('cmp', 'r4, #0xf0000000'),
    0x3a930: ('bne', '#0x3a98c'),
    0x3a954: ('ldr', 'r0, [pc, #0x508]'),
    0x3a958: ('str', 'r7, [r0]'),
    0x3a978: ('mov', 'r0, #0xd'),
    0x3a97c: ('blx', 'r2'),
    0x3a980: ('cmn', 'r0, #1'),
    0x3a984: ('bne', '#0x3a9cc'),
    0x3f414: ('bl', '#0x3f42c'),
    0x3f42c: ('ldr', 'r1, [pc, #0x40c]'),
    0x3f430: ('ldr', 'r1, [r1]'),
    0x3f434: ('ldr', 'r1, [r1, #0x10]'),
    0x3f438: ('ldr', 'r1, [r1, #8]'),
    0x3f43c: ('ldr', 'r0, [pc, #-0x98c]'),
    0x3f440: ('str', 'r1, [r0, #0x40]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    graph_path = Path(__file__).resolve().parents[1] / 'evidence/cb49-descriptor-graph.json'
    graph = json.loads(graph_path.read_text())
    assert graph['manifest_sha256'] == sha((image.directory / 'MANIFEST.json').read_bytes())
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert image.u32(0x52a444 + 13 * 8) == 13
    assert image.u32(0x52a444 + 13 * 8 + 4) == 0x3f3b4
    rows = []
    for entry in graph['index1_one_or_f_branches']:
        parent = int(entry['parent'], 16)
        child = int(entry['child']['pointer'], 16)
        assert image.u32(image.u32(parent + 8) + 12 + 8) == child
        nibble = image.u32(child) >> 28
        assert nibble in (1, 15)
        nested = image.u32(child + 16)
        selected = image.u32(nested + 8)
        rows.append(dict(parent=f'0x{parent:08x}',
                         saved_parent_byte_pointer=f'0x{image.u32(parent + 12):08x}',
                         child=f'0x{child:08x}', high_nibble=nibble,
                         saved_child_nested_pointer=f'0x{nested:08x}',
                         saved_selector13_pointer=f'0x{selected:08x}'))
    f_rows = [r for r in rows if r['high_nibble'] == 15]
    one_rows = [r for r in rows if r['high_nibble'] == 1]
    assert len(rows) == 14 and len(f_rows) == 13 and len(one_rows) == 1
    assert one_rows[0]['parent'] == '0xc09b16d8'
    assert one_rows[0]['saved_parent_byte_pointer'] == '0x00000000'
    assert all(r['saved_parent_byte_pointer'] != '0x00000000' for r in f_rows)
    assert all(r['saved_selector13_pointer'] != '0x000dac74' for r in f_rows)
    result = {
        'scope': 'Saved index-1 one/F children from the graph census and saved child nested callback pointer; conditional on unchanged runtime fields',
        'manifest_sha256': graph['manifest_sha256'],
        'graph_evidence_sha256': sha(graph_path.read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'selector13_table_address': '0x0052a444',
        'selector13_callback': '0x0003f3b4',
        'f_branch_count': len(f_rows), 'one_branch_count': len(one_rows),
        'rows': rows,
        'conclusion': 'All 13 saved F-branch child pointer chains select a value other than dac74 for the selector-13 rewrite of c140e8f4; the one saved index-1 nibble-1 parent has null guard pointer.',
        'limitations': [
            'The child [+0x10] pointer, its target [+8], and the selector table can change in runtime RAM.',
            'Calls preceding selector 13 may mutate pointers; this is not a whole-program impossibility proof.',
            'The nibble-1 route bypasses selector 13 but still has its own callback and pointer conditions.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; {len(f_rows)} F rows, none saved selector-13 pointer dac74')


if __name__ == '__main__':
    main()
