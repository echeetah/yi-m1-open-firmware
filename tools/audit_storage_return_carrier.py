#!/usr/bin/env python3
"""Read-only byte audit of the 0x273f0 return and storage cutset."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x273f0: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x273f8: ('beq', '#0x27548'),
    0x27428: ('cmp', 'r7, #0'),
    0x2742c: ('beq', '#0x27548'),
    0x2745c: ('cmp', 'sl, #0'),
    0x27460: ('beq', '#0x27490'),
    0x27484: ('mov', 'r0, r5'),
    0x27488: ('bl', '#0x27308'),
    0x2748c: ('b', '#0x27548'),
    0x27548: ('b', '#0x27234'),
    0x27234: ('mov', 'r0, #1'),
    0x27238: ('pop', '{r4, r5, r6, r7, sl, pc}'),
    0x2733c: ('beq', '#0x273ec'),
    0x2737c: ('bl', '#0x19b6b4'),
    0x273ec: ('b', '#0x272ec'),
    0x272f4: ('pop', '{r0, r4, r5, r6, r7, pc}'),
    0x1f2b50: ('bl', '#0x1d976c'),
    0x1d976c: ('ldr', 'r2, [pc, #0x1c4]'),
    0x1d9770: ('mov', 'r1, #0x1b'),
    0x1d9774: ('b', '#0x1da198'),
    0x1df870: ('bl', '#0x1e0438'),
    0x1e0420: ('bl', '#0x1fde8c'),
    0x1e0424: ('str', 'r0, [r4, #0x80]'),
    0x1fdf28: ('ldr', 'r0, [r4, #8]'),
    0x1fdf30: ('beq', '#0x1fe25c'),
    0x1fdf34: ('ldr', 'r0, [r0, #0x10]'),
    0x1fdf38: ('ldr', 'r1, [r0, #0x44]'),
    0x1fdf3c: ('blx', 'r1'),
    0x1fe2c8: ('ldr', 'r0, [r4, #8]'),
    0x1fe2d8: ('bl', '#0x1fe2e4'),
    0x1fe2dc: ('mov', 'r0, #2'),
    0x1fe304: ('ldr', 'r0, [r2, #0x10]'),
    0x1fe308: ('ldr', 'r0, [r0, #0x60]'),
    0x1fe30c: ('ldr', 'r0, [r0, #0x38]'),
    0x1fe314: ('ldr', 'r2, [r0, #0x50]'),
    0x1fe318: ('bx', 'r2'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        rows.append(row)
    assert im.u32(0x1d9938) == 0x1006
    direct = im.branch_candidates([0x27308, 0x27234])
    assert any(row['vma'] == '0x00027488' for row in direct['0x00027308'])
    assert any(row['vma'] == '0x00027548' for row in direct['0x00027234'])
    result = {
        'scope': 'SHA-256-verified canonical sections; selected instruction edges, not full CFG or runtime trace',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'direct_branch_candidates': direct,
        'conclusion': '0x273f0 can call 0x27308 and then branches to a common return-1 block. The later storage backend remains indirect at 0x1fdf3c and 0x1fe318; no physical carrier identified.',
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(rows)} anchors')


if __name__ == '__main__':
    main()
