#!/usr/bin/env python3
"""Read-only bounded audit of direct 32e80/808cc/33c44 effects."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'root_32e80': (0x32e80, 0x32eb8),
    'root_tail': (0x2b1bc, 0x2b1c8),
    '350998': (0x350998, 0x3509a8),
    '808cc_body': (0x808cc, 0x80c68),
    '33c44': (0x33c44, 0x33c5c),
}

ANCHORS = {
    0xb17fc: ('bl', '#0x32e80'),
    0x2d830: ('bl', '#0x32e80'),
    0x32e84: ('ldr', 'r1, [pc, #0x948]'),
    0x32e88: ('bl', '#0x350998'),
    0x32e8c: ('bl', '#0x198eec'),
    0x32e90: ('bl', '#0x808cc'),
    0x32e94: ('bl', '#0x33c44'),
    0x32e98: ('bl', '#0x2d398'),
    0x32e9c: ('cmp', 'r0, #0'),
    0x32ea0: ('bne', '#0x32eb0'),
    0x32ea4: ('bl', '#0x8c314'),
    0x32eac: ('bleq', '#0x8c31c'),
    0x32eb0: ('ldr', 'r1, [pc, #0x91c]'),
    0x32eb4: ('b', '#0x2b1bc'),
    0x2b1bc: ('bl', '#0x395ea8'),
    0x2b1c0: ('pop', '{lr}'),
    0x2b1c4: ('b', '#0x198d64'),
    0x35099c: ('mvn', 'r2, #0'),
    0x3509a0: ('bl', '#0x395ea8'),
    0x808d4: ('ldr', 'r0, [pc, #0x3e0]'),
    0x808d8: ('mov', 'r4, #0'),
    0x808dc: ('strb', 'r4, [r0]'),
    0x80c48: ('ldr', 'r0, [pc, #0x38]'),
    0x80c4c: ('str', 'r5, [r0, #0x30]'),
    0x80c50: ('cmp', 'r6, #0'),
    0x80c54: ('ldreq', 'r1, [pc, #0x60]'),
    0x80c58: ('moveq', 'r0, #1'),
    0x80c5c: ('strbeq', 'r0, [r1]'),
    0x33c44: ('ldr', 'r1, [pc, #-0x4b0]'),
    0x33c48: ('ldr', 'r0, [r1, #0x2c]'),
    0x33c4c: ('ldr', 'r1, [pc, #-0x500]'),
    0x33c50: ('strh', 'r0, [r1]'),
    0x33c54: ('mov', 'r0, #3'),
    0x33c58: ('mov', 'pc, lr'),
}

LITERALS = {
    0x32e84: '0xc140e47c',
    0x32eb0: '0xc140e47c',
    0x808d4: '0xc14c7dbe',
    0x80c48: '0xc1401074',
    0x80c54: '0xc14c7dbe',
    0x33c44: '0xc1401074',
    0x33c4c: '0xc14c4bfa',
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    groups = {name: image.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(r['vma'], 16): r for group in groups.values() for r in group}
    for addr in (0xb17fc, 0x2d830):
        rows[addr] = image.disasm(addr, addr + 4)[0]
    for addr, expected in ANCHORS.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row, expected)
    for addr, expected in LITERALS.items():
        assert rows[addr]['literal']['u32'] == expected, (hex(addr), rows[addr])
    body_stores = [int(r['vma'], 16) for r in groups['808cc_body']
                   if r['mnemonic'].startswith(('str', 'stm'))]
    assert body_stores == [0x808dc, 0x8090c, 0x80914, 0x80988, 0x80c4c, 0x80c5c]
    evidence = {
        'scope': 'direct 32e80 control flow and complete own-store census of nested 808cc plus 33c44; not all transitive effects',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'asserted_literal_count': len(LITERALS),
        'windows': groups,
        'entry_call_anchors': {f'0x{a:08x}': rows[a] for a in (0xb17fc, 0x2d830)},
        'all_808cc_direct_store_sites': [f'0x{a:08x}' for a in body_stores],
        'direct_effects': [
            {'site': '0x000808dc', 'target': '0xc14c7dbe', 'value': 0, 'condition': 'unconditional on entry to 808cc'},
            {'site': '0x00080c4c', 'target': '0xc14010a4', 'value': 'r5', 'condition': 'when tail 80c48 is reached'},
            {'site': '0x00080c5c', 'target': '0xc14c7dbe', 'value': 1, 'condition': 'r6==0 when tail 80c50 is reached'},
            {'site': '0x00033c50', 'target': '0xc14c4bfa', 'value': 'halfword from c14010a0', 'condition': '33c44 called'},
        ],
        'deduction': 'these resolved direct stores are not c1401178; 32e80 still calls several unclassified functions, so preference preservation is not proved',
        'limits': [
            'The complete 808cc body contains many nested calls; their stores are not transitively classified.',
            '198eec, 2d398, 395ea8, 198d64 and optional 8c314/8c31c effects are not ruled out.',
            'An IRQ, DMA or another task may change preference between calls.',
            'No camera runtime state or NAND contents were observed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'resolved_direct_effects': len(evidence['direct_effects'])}))


if __name__ == '__main__':
    main()
