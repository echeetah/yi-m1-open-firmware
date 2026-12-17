#!/usr/bin/env python3
"""Read-only direct A32 send-site census for 0x126d88 and GUI queue identity."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


GUI = {
    0x25250: '0x25214 argument: saved direct callers 0x800e10/11 or 0x200100',
    0x2544c: '0x253b4 input from 0xed8a4 saved table 0xc09b5750',
    0x254d0: '0x2547c argument: eleven direct callers audited in pass 139',
    0x2553c: '0x254e8 explicit 0x80000f00',
    0x2562c: '0x25558 ring consumer outer word 0',
    0x25908: 'explicit 0x10020',
    0x259bc: 'explicit 0x10021',
    0x25a68: '0x2676c explicit 0x10080',
    0x25b0c: 'explicit 0x10090',
    0x25c6c: 'explicit 0x10091',
    0x25d88: 'explicit 0x800e11',
    0x25e48: 'explicit 0x10020',
    0x25e7c: 'explicit 0x10020',
    0x260f4: '0x25efc saved table result; no code 0x62 in 62 entries',
    0x261b4: 'explicit 0x800e11',
}
OTHER = {
    0x26084: '0xc14e1244 via r5=[r4]',
    0x260ac: '0xc14e1244 via r5=[r4]',
    0x26c78: '0xc14e1258',
    0x26ce4: '0xc14e1258',
    0x26d60: '0xc14e1258',
}
ANCHORS = {
    0x266e4: ('ldr', 'r2, [pc, #-0xb44]', 0xc14e1248),
    0x2670c: ('ldr', 'r0, [r2]', None),
    0x253f4: ('ldr', 'r4, [pc, #0x7ac]', 0xc14e1248),
    0x25924: ('ldr', 'r4, [pc, #0x27c]', 0xc14e1248),
    0x25ddc: ('ldr', 'r4, [pc, #-0x23c]', 0xc14e1248),
    0x7cee8: ('ldr', 'r0, [r4]', None),
    0x26024: ('ldr', 'r4, [pc, #-0x490]', 0xc14e1244),
    0x26060: ('ldr', 'r5, [r4]', None),
    0x260ec: ('ldr', 'r0, [r4, #4]', None),
    0x261ac: ('ldr', 'r0, [r4, #4]', None),
    0x26c6c: ('ldr', 'r2, [pc, #0x134]', 0xc14e1258),
    0x26cd4: ('ldr', 'r2, [pc, #0xcc]', 0xc14e1258),
    0x26d50: ('ldr', 'r2, [pc, #0x50]', 0xc14e1258),
    0x25230: ('str', 'r4, [sp]', None),
    0x25410: ('str', 'r5, [sp, #0x68]', None),
    0x254a0: ('str', 'r4, [sp]', None),
    0x25504: ('str', 'r3, [sp]', None),
    0x25564: ('add', 'r0, sp, #0x14', None),
    0x255fc: ('add', 'r0, sp, #0x18', None),
    0x25fb8: ('str', 'r0, [sp]', None),
}
CODE_LITERALS = {
    0x1bb78: 0x800e11,
    0x1bbc0: 0x800e11,
    0x26874: 0x800e10,
    0x281c8: 0x200100,
    0x254fc: 0x80000f00,
    0x258e4: 0x10020,
    0x25938: 0x10021,
    0x2676c: 0x10080,
    0x25ae8: 0x10090,
    0x25b30: 0x10091,
    0x25d64: 0x800e11,
    0x25e24: 0x10020,
    0x25e58: 0x10020,
    0x2618c: 0x800e11,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    branches = image.branch_candidates([0x126d88])['0x00126d88']
    actual = {int(row['vma'], 16) for row in branches}
    assert actual == set(GUI) | set(OTHER) and len(actual) == 20
    anchors = []
    for pc, (mnemonic, operands, value) in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if value is not None:
            assert row['literal']['u32'] == f'0x{value:08x}'
        anchors.append(row)
    literals = []
    for pc, value in CODE_LITERALS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert row['mnemonic'].startswith('ldr') and row['literal']['u32'] == f'0x{value:08x}'
        literals.append(row)
    mask_table = []
    for index in range(12):
        address = 0xc09b5750 + index * 8
        code = image.u32(address + 4)
        mask_table.append({'address': f'0x{address:08x}', 'code': f'0x{code:08x}',
                           'bytes_hex': image.read(address, 8).hex()})
    assert mask_table[0]['code'] == '0x000400d0'
    assert all(row['code'] != '0x00000062' for row in mask_table)
    assert [r['vma'] for r in image.branch_candidates([0x25214])['0x00025214']] == [
        '0x0001bb7c', '0x0001bbc4', '0x00026878', '0x000282b8'
    ]
    assert [r['vma'] for r in image.branch_candidates([0x253b4])['0x000253b4']] == ['0x000ed928']
    result = {
        'scope': 'All aligned direct B/BL encodings to 0x126d88; queue-slot and saved-code provenance',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'gui_senders': [{'site': image.disasm(pc, pc + 4)[0], 'saved_first_word_source': source}
                        for pc, source in GUI.items()],
        'other_queue_senders': [{'site': image.disasm(pc, pc + 4)[0], 'queue_source': source}
                                for pc, source in OTHER.items()],
        'queue_identity_anchors': anchors, 'code_literal_anchors': literals,
        'gui_mask_source_table': mask_table,
        'limitations': [
            'Classification follows saved pointer literals and the shown local register chains, not live queue handles.',
            'Callbacks, alias stores, runtime table changes, and the five GUI transformers can change a code after these local writes.',
            'Aligned direct branches do not cover indirect senders or alternate firmware/runtime modules.',
            'No live camera delivery or pairing result has been measured.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(GUI)} GUI queue send sites; {len(OTHER)} adjacent-queue sites; {len(anchors)} identity anchors')


if __name__ == '__main__':
    main()
