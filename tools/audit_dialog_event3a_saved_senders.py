#!/usr/bin/env python3
"""Bounded read-only census of saved direct GUI queue code 0x3a candidates."""

import json
from pathlib import Path
import sys

from audit_gui_queue_direct_senders import GUI, OTHER, CODE_LITERALS
from audit_gui_queue_2547c_codes import LITERAL_CALLERS, DYNAMIC_CALLERS
from trusted_image import Image, sha


def checked(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    direct = im.branch_candidates([0x126d88])['0x00126d88']
    assert {int(row['vma'], 16) for row in direct} == set(GUI) | set(OTHER)
    assert len(GUI) == 15 and len(OTHER) == 5

    fixed = []
    for pc, value in CODE_LITERALS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert row['mnemonic'].startswith('ldr') and row['literal']['u32'] == f'0x{value:08x}'
        assert value != 0x3a
        fixed.append({'site': row, 'code': f'0x{value:08x}'})

    caller_rows = []
    callers = im.branch_candidates([0x2547c])['0x0002547c']
    assert {int(row['vma'], 16) for row in callers} == set(LITERAL_CALLERS) | set(DYNAMIC_CALLERS)
    for pc, (load_pc, value) in LITERAL_CALLERS.items():
        row = im.disasm(load_pc, load_pc + 4)[0]
        assert row['literal']['u32'] == f'0x{value:08x}' and value != 0x3a
        caller_rows.append({'call': f'0x{pc:08x}', 'load': row, 'code': f'0x{value:08x}'})
    checked(im, 0x281c8, 'ldr', 'r4, [pc, #0xf4]')
    assert im.disasm(0x281c8, 0x281cc)[0]['literal']['u32'] == '0x00200100'
    for pc in DYNAMIC_CALLERS:
        row = checked(im, pc - 8, 'add', 'r0, r4, #2')
        caller_rows.append({'call': f'0x{pc:08x}', 'load': row,
                            'code': '0x00200102 if r4 stays 0x00200100'})

    tables = {}
    for name, base, count, stride in (
            ('c09b5750', 0xc09b5750, 12, 8),
            ('c09b08bc', 0xc09b08bc, 63, 16)):
        rows = [{'index': i, 'address': f'0x{base + i*stride + 4:08x}',
                 'code': f'0x{im.u32(base + i*stride + 4):08x}'}
                for i in range(count)]
        assert all(int(row['code'], 16) != 0x3a for row in rows)
        tables[name] = {'rows': rows, 'exact_0x3a': []}

    ring = [
        checked(im, 0x25560, 'mov', 'r5, #0'),
        checked(im, 0x25564, 'add', 'r0, sp, #0x14'),
        checked(im, 0x25568, 'mov', 'r1, #0x26'),
        checked(im, 0x2556c, 'bl', '#0x18df70'),
        checked(im, 0x255e0, 'add', 'r7, sp, #0x14'),
        checked(im, 0x255fc, 'add', 'r0, sp, #0x18'),
        checked(im, 0x25600, 'mov', 'r2, #0x90'),
        checked(im, 0x25604, 'bl', '#0x18dbb0'),
        checked(im, 0x25624, 'mov', 'r1, r7'),
        checked(im, 0x2562c, 'bl', '#0x126d88'),
    ]

    transform = [
        checked(im, 0x14df5c, 'mov', 'r5, r0'),
        checked(im, 0x14df6c, 'ldr', 'r0, [r5]'),
        checked(im, 0x14e2a4, 'ldr', 'r0, [pc, #0x238]'),
        checked(im, 0x14e2a8, 'str', 'r0, [r5]'),
    ]
    assert transform[2]['literal']['u32'] == '0x000200c0'
    direct_stores = [row for row in im.disasm(0x14df54, 0x14e3a8)
                     if row['mnemonic'].startswith(('str', 'stm')) and row['operands'].endswith('[r5]')]
    assert [row['vma'] for row in direct_stores] == ['0x0014e2a8']
    # 0x3a misses the first three equalities; the remaining comparisons are
    # deliberately not modeled as a full CFG here.
    first_three = [(0x3a - 0x10) & 0xffffffff,
                   (0x3a - 0x10 - 0x49) & 0xffffffff,
                   (0x3a - 0x10 - 0x49 - 9) & 0xffffffff]
    assert all(value != 0 for value in first_three)

    result = {
        'scope': 'All aligned direct 0x126d88 GUI senders: saved first-word 0x3a candidates and direct transformer rewrite',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'dependency_auditor_sha256': {
            'direct_senders': sha((Path(__file__).parent/'audit_gui_queue_direct_senders.py').read_bytes()),
            '2547c_callers': sha((Path(__file__).parent/'audit_gui_queue_2547c_codes.py').read_bytes()),
        },
        'direct_gui_send_sites': [f'0x{pc:08x}' for pc in sorted(GUI)],
        'other_queue_send_sites': [f'0x{pc:08x}' for pc in sorted(OTHER)],
        'fixed_saved_code_literals': fixed,
        '2547c_direct_caller_codes': caller_rows,
        'saved_code_tables': tables,
        'ring_outer_word_zero_anchors': ring,
        'transform_0x14df54': {'anchors': transform, 'direct_stores_to_r5_word': direct_stores,
                                'first_three_subtractions_for_0x3a': [f'0x{x:08x}' for x in first_three]},
        'conclusion': 'No exact saved first word 0x3a in the locally classified 15 direct GUI senders; the one direct transformer store writes 0x200c0, not 0x3a.',
        'limits': [
            'The ring outer-zero deduction assumes no alias/callee store changes sp+0x14 after the shown zero-fill.',
            'The two r4+2 callers depend on callee-saved r4 and unchanged local state.',
            'Saved RAM tables, indirect senders, aliases, callbacks and five later GUI handlers are not excluded.',
            'This is a bounded static source census, not a proof that 0x3a or 0x6f is unreachable at runtime.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('15 direct GUI senders; 14 fixed literals; 11 direct 0x2547c callers; 75 table rows; no exact saved 0x3a')


if __name__ == '__main__':
    main()
