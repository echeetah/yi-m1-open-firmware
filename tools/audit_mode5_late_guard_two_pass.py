#!/usr/bin/env python3
"""Read-only A32 proof of the two-pass top-level late guard control path."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xb1fec: ('ldrb', 'r0, [r1]'),
    0x30fa6c: ('mov', 'r4, #0'),
    0x30fa70: ('cmp', 'r0, #1'),
    0xb1738: ('ldrne', 'r2, [pc, #0x68c]'),
    0xb1740: ('ldrne', 'r0, [r2, #0x1d0]'),
    0xb1748: ('cmpne', 'r0, r1'),
    0xb1754: ('strbeq', 'r6, [r1, #0xc]'),
    0xb1760: ('bl', '#0xb1690'),
    0xb1764: ('cmp', 'r0, #0'),
    0xb1768: ('beq', '#0xb17cc'),
    0xb176c: ('mov', 'r0, #3'),
    0xb1770: ('bl', '#0x2fe23c'),
    0xb1774: ('cmn', 'r0, #1'),
    0xb1778: ('beq', '#0xb17cc'),
    0xb177c: ('bl', '#0xa295c'),
    0xb1780: ('ldr', 'r1, [pc, #0x6d8]'),
    0xb1784: ('bl', '#0xf6e48'),
    0xb1788: ('bne', '#0xb17b8'),
    0xf6e48: ('ldrb', 'r0, [r1]'),
    0xf6e4c: ('cmp', 'r0, #0'),
    0xb17bc: ('bl', '#0x33d64'),
    0xb17c0: ('mov', 'r0, #0'),
    0xb17c4: ('bl', '#0x38858'),
    0xb17c8: ('b', '#0xb1830'),
    0xb1830: ('cmp', 'r5, #0'),
    0xb1834: ('beq', '#0xb17cc'),
    0xb17cc: ('bl', '#0xb1690'),
    0xb17d0: ('cmp', 'r0, #0'),
    0xb17d4: ('beq', '#0xb17e8'),
    0xb17d8: ('mov', 'r0, #3'),
    0xb17dc: ('bl', '#0x2fe23c'),
    0xb17e0: ('cmp', 'r0, #1'),
    0xb17e4: ('beq', '#0xb17f0'),
    0xb17f0: ('bl', '#0xa2c48'),
    0xb17f4: ('bl', '#0x2d818'),
    0xb17f8: ('bl', '#0x2d808'),
    0xb17fc: ('bl', '#0x32e80'),
    0xb1800: ('mov', 'r0, #1'),
    0xb1804: ('subs', 'r0, r0, #1'),
    0xb1808: ('beq', '#0xb1824'),
    0xb1824: ('bl', '#0xb16ec'),
    0xb1828: ('bl', '#0x312454'),
    0xb182c: ('moveq', 'r4, #1'),
    0xb1838: ('b', '#0x11b98'),
    0xb1728: ('b', '#0x19d44'),
    0x19d44: ('mov', 'r0, #1'),
    0x312454: ('mov', 'r5, r0'),
    0x312458: ('cmp', 'r5, #1'),
    0x11b98: ('mov', 'r0, r4'),
    0xb1c54: ('bl', '#0xb172c'),
    0xb1c58: ('movs', 'r4, r0'),
    0xb1c7c: ('bl', '#0xb1930'),
    0xb1940: ('ldrb', 'r0, [r3, #0xc]'),
    0xb1950: ('beq', '#0xb197c'),
    0xb19a0: ('mov', 'r0, #5'),
    0xb19c4: ('bl', '#0xb4cf0'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = {}
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row)
        rows[f'0x{addr:08x}'] = row
    assert rows['0x000b1738']['literal']['u32'] == '0xc14038e4'
    assert rows['0x000b1780']['literal']['u32'] == '0xc14e11ca'
    assert im.disasm(0xb173c, 0xb1740)[0]['literal']['u32'] == '0x554f4646'
    assert im.disasm(0xb174c, 0xb1750)[0]['literal']['u32'] == '0xc140116c'
    assert im.disasm(0xb193c, 0xb1940)[0]['literal']['u32'] == '0xc140116c'
    evidence = {
        'scope': 'top-level two-pass path only; nested callees not proved preference-preserving',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'anchors': rows,
        'input_constraints': [
            '[c14c7d21]!=1 and [c14038e4+0x1d0]!=0x554f4646 avoid early reset',
            'first and second b1690 calls return 1 on compatible handle/MMIO state',
            'first 2fe23c(3) returns any value except -1; second returns 1',
            '[c14e11ca]!=0 selects b1788→b17b8',
            'r5 remains 0 through first-pass callees until b1830 backedge',
            'late second-pass callees return normally and preserve c1401178=1',
            'b16ec returns normally through 19d44 with r0=1',
        ],
        'top_level_route': [
            'b172c→b1760→b1770→b177c→b1784→b17b8→b17bc→b17c4→b17c8→b1830→b17cc',
            'b17cc→b17dc→b17f0→b17f4→b17f8→b17fc→b1824→b16ec→b1828→b182c→b1838→11b98',
            'b1c54→b1c7c→b1930→b1940(byte=1)→b1950→b19a0→b19c4(5)',
        ],
        'direct_preference_store_on_selected_top_level_path': False,
        'unresolved_callees': [
            'a295c', '33d64', '38858', 'a2c48', '2d818', '2d808', '32e80',
            'b16ec nested callees', 'b1930 nested callees',
        ],
        'not_proved': [
            'No camera state is measured; the input constraints are a conditional witness.',
            'Nested callees, IRQ, DMA and tasks could change preference or guard state.',
            'First-pass r5 preservation is not yet verified for non-ABI callees.',
            'No NVRAM source or actual backend-5 enumeration is established.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS)}))


if __name__ == '__main__':
    main()
