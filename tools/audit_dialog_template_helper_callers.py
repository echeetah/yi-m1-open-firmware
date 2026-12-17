#!/usr/bin/env python3
"""Verify immediate template-helper calls to the packet wrapper (bounded subset)."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


EXPECTED = {
    0xa2264: (0x31691c, 0x01030002),
    0xa2270: (0x3b4590, 0x02030002),
    0xa23fc: (0x31691c, 0x03030002),
    0xa2408: (0x3b4590, 0x04030002),
    0xa2e84: (0x3b4590, 0x07030002),
    0xa5ed4: (0x3b4590, 0x0a030002),
    0xa5efc: (0x3b4590, 0x0a030002),
    0xa6b30: (0x3b4590, 0x0a030002),
    0xa7940: (0x3b4590, 0x07030002),
    0xa92c4: (0x31691c, 0x0a030002),
    0xa9300: (0x3b4590, 0x0a030002),
    0xa9380: (0x3b4590, 0x0c030002),
    0xa9430: (0x3b4590, 0x0f030002),
    0xa98d8: (0x3b4590, 0x00070002),
    0xa9d08: (0x3b4590, 0x0e030002),
    0xa9e0c: (0x3b4590, 0x0e030002),
    0xaa3d8: (0x3b4590, 0x07030002),
    0xaa80c: (0x31691c, 0x01030002),
    0xaa818: (0x3b4590, 0x02030002),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    assert [(r['mnemonic'], r['operands']) for r in image.disasm(0x31691c, 0x316928)] == [
        ('str', 'r0, [sp, #0x1c]'), ('add', 'r0, sp, #0x1c'), ('mov', 'pc, lr')]
    assert [(r['mnemonic'], r['operands']) for r in image.disasm(0x3b4590, 0x3b459c)] == [
        ('str', 'r0, [sp]'), ('mov', 'r0, sp'), ('mov', 'pc, lr')]
    candidates = image.branch_candidates([0x109e5c])['0x00109e5c']
    candidate_addresses = {int(row['vma'], 16) for row in candidates}
    assert len(candidates) == 118
    records = []
    for call, (helper, word) in EXPECTED.items():
        assert call in candidate_addresses
        rows = image.disasm(call-20, call+4)
        assert (rows[-1]['mnemonic'], rows[-1]['operands']) == ('bl', '#0x109e5c')
        assert (rows[-2]['mnemonic'], rows[-2]['operands']) == ('bl', f'#0x{helper:x}')
        literal_loads = [row for row in rows[:-2] if row['mnemonic'] == 'ldr' and
                         row['operands'].startswith('r0, [pc, ') and 'literal' in row]
        assert literal_loads, hex(call)
        literal = literal_loads[-1]
        assert int(literal['literal']['u32'],16) == word, (hex(call), literal)
        assert word.to_bytes(4, 'little')[2] in (3,7)
        # No instruction between the literal load and the helper rewrites r0.
        tail = rows[rows.index(literal)+1:-2]
        assert all(not row['operands'].startswith('r0, ') for row in tail), (hex(call),tail)
        records.append({'call':f'0x{call:08x}', 'helper':f'0x{helper:08x}',
                        'template_word':f'0x{word:08x}',
                        'source_plus_2':word.to_bytes(4,'little')[2],
                        'anchors':rows})
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        'scope':'Nineteen immediate calls through 0x31691c/0x3b4590 into 0x109e5c. Local four-byte template only; no transitive alias or runtime-delivery claim.',
        'manifest_sha256':sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256':sha(Path(__file__).read_bytes()),
        'helper_31691c':image.disasm(0x31691c,0x316928),
        'helper_3b4590':image.disasm(0x3b4590,0x3b459c),
        'records':records,
    },ensure_ascii=False,indent=2)+'\n')
    print(f'{len(records)} immediate template-helper callers; byte2 is 3 or 7')


if __name__ == '__main__':
    main()
