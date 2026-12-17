#!/usr/bin/env python3
"""Read-only direct-effect audit of the two calls before the shadow copy."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'startup': (0xdbac, 0xdbc0),
    'callback_registration': (0xf670, 0xf6ac),
    'registration_store': (0x2914, 0x291c),
    'registered_handlers': (0xf530, 0xf670),
    'timer_initialization': (0x191b78, 0x191c14),
    'timer_epilogue': (0x1dddc, 0x1dde4),
    'shadow_copy': (0xf5508, 0xf554c),
}

ANCHORS = {
    0xdbb0: ('bl', '#0xf670'),
    0xdbb4: ('bl', '#0x191b78'),
    0xdbb8: ('bl', '#0xf5508'),
    0xf674: ('ldr', 'r1, [pc, #0x80]'),
    0xf678: ('mov', 'r0, #4'),
    0xf67c: ('bl', '#0x2914'),
    0xf680: ('ldr', 'r1, [pc, #0x78]'),
    0xf684: ('mov', 'r0, #3'),
    0xf688: ('bl', '#0x2914'),
    0xf68c: ('ldr', 'r1, [pc, #0x70]'),
    0xf690: ('mov', 'r0, #1'),
    0xf694: ('bl', '#0x2914'),
    0xf698: ('ldr', 'r1, [pc, #0x68]'),
    0xf69c: ('mov', 'r0, #2'),
    0xf6a0: ('bl', '#0x2914'),
    0x2914: ('ldr', 'r2, [pc, #4]'),
    0x2918: ('str', 'r1, [r2, r0, lsl #2]'),
    0xf57c: ('b', '#0xf57c'),
    0xf5cc: ('b', '#0xf5cc'),
    0xf61c: ('b', '#0xf61c'),
    0xf66c: ('b', '#0xf66c'),
    0x191b80: ('ldr', 'r0, [pc, #0x27c]'),
    0x191b84: ('bl', '#0xc1854'),
    0x191b88: ('ldr', 'r0, [pc, #0x278]'),
    0x191b8c: ('mov', 'r1, #0x80'),
    0x191b90: ('bl', '#0x18df70'),
    0x191bac: ('mov', 'r1, sp'),
    0x191bb0: ('mov', 'r0, #5'),
    0x191bb4: ('bl', '#0x557c'),
    0x191bc4: ('add', 'r0, sp, #0x10'),
    0x191bc8: ('stm', 'r0, {r1, r2, r3}'),
    0x191bd0: ('strh', 'r0, [sp, #0x1c]'),
    0x191be0: ('ldr', 'r0, [pc, #0x214]'),
    0x191be8: ('str', 'r4, [r0]'),
    0x191bf4: ('ldr', 'r1, [pc, #0x1fc]'),
    0x191bf8: ('str', 'r0, [r1]'),
    0x191c08: ('ldr', 'r4, [pc, #0x1e4]'),
    0x191c0c: ('str', 'r0, [r4]'),
    0x191c10: ('b', '#0x1dddc'),
    0x1dddc: ('add', 'sp, sp, #0x20'),
    0x1dde0: ('pop', '{r4, pc}'),
    0xf550c: ('ldr', 'r0, [pc, #0x1ac]'),
    0xf5510: ('ldr', 'r1, [pc, #0x1bc]'),
    0xf5514: ('str', 'r1, [r0]'),
    0xf5540: ('ldr', 'r0, [pc, #0x128]'),
    0xf5544: ('mov', 'r2, #0x4a0'),
    0xf5548: ('bl', '#0x18cbb4'),
}

LITERALS = {
    0x2914: '0xc14de414',
    0xf674: '0x0000f530',
    0xf680: '0x0000f580',
    0xf68c: '0x0000f620',
    0xf698: '0x0000f5d0',
    0x191b80: '0xc144eeec',
    0x191b88: '0xc144efec',
    0x191be0: '0xc09cf064',
    0x191bf4: '0xc09cf068',
    0x191c08: '0xc09cf06c',
    0xf550c: '0xc1403d88',
    0xf5510: '0x5ffe0000',
    0xf5540: '0xc14038e4',
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    groups = {name: image.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in groups.values() for row in group}
    assert len(rows) == sum(len(group) for group in groups.values())
    for addr, expected in ANCHORS.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row, expected)
    for addr, expected in LITERALS.items():
        assert rows[addr]['literal']['u32'] == expected, (hex(addr), rows[addr])
    table = int(LITERALS[0x2914], 16)
    registrations = []
    for index, site in ((4, 0xf674), (3, 0xf680), (1, 0xf68c), (2, 0xf698)):
        registrations.append({'index': index, 'table_slot': f'0x{table + 4 * index:08x}',
                              'function': LITERALS[site]})
    direct_stores = [
        {'site': '0x00002918', 'destination': 'c14de414 + 4*index',
         'indexes': [4, 3, 1, 2]},
        {'site': '0x00191bc8', 'destination': 'timer initialization local sp+0x10'},
        {'site': '0x00191bd0', 'destination': 'timer initialization local sp+0x1c'},
        {'site': '0x00191be8', 'destination': '0xc09cf064'},
        {'site': '0x00191bf8', 'destination': '0xc09cf068'},
        {'site': '0x00191c0c', 'destination': '0xc09cf06c'},
    ]
    evidence = {
        'scope': 'immediate direct stores and arguments of f670 and 191b78, called before f5508; not a transitive callgraph audit',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'asserted_literal_count': len(LITERALS),
        'windows': groups,
        'registered_callbacks': registrations,
        'direct_store_targets': direct_stores,
        'deduction': 'f670 registers four function pointers whose visible bodies end in self-loops; visible 191b78 direct stores target local stack and three timer words, so these direct stores do not fill 5ffe0000 before f5508',
        'limits': [
            'Nested callees of 191b78 and asynchronous hardware activity are not classified here.',
            'The registered handlers have terminal self-loops in the saved code; abnormal return, async activity and nested handler side effects are not modeled.',
            'Earlier boot stages and BootROM may fill 5ffe0000.',
            'No live RAM, NAND page, or camera execution was observed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'registrations': len(registrations),
                      'direct_store_targets': len(direct_stores)}))


if __name__ == '__main__':
    main()
