#!/usr/bin/env python3
"""Read-only exact direct-caller code census for GUI sender 0x2547c."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


LITERAL_CALLERS = {
    0x1d37c: (0x1d374, 0x10071),
    0x1d408: (0x1d400, 0x10070),
    0x2123c: (0x21234, 0x1000f1),
    0x21a54: (0x21a4c, 0x1000f1),
    0x21c7c: (0x21c74, 0x1000f0),
    0x21e80: (0x21e78, 0x1000f0),
    0x221a4: (0x2219c, 0x1000f1),
    0x226c4: (0x226bc, 0x1000f2),
    0x2841c: (0x28414, 0x200102),
}
DYNAMIC_CALLERS = (0x28210, 0x282ac)
ANCHORS = {
    0x2547c: ('push', '{r4, r5, r6, lr}'),
    0x2548c: ('bl', '#0x3fefdc'),
    0x3fefdc: ('mov', 'r4, r0'),
    0x254a0: ('str', 'r4, [sp]'),
    0x254c4: ('ldr', 'r2, [pc, #0x6dc]'),
    0x254cc: ('bl', '#0x2670c'),
    0x254d0: ('bl', '#0x126d88'),
    0x281c8: ('ldr', 'r4, [pc, #0xf4]'),
    0x28208: ('add', 'r0, r4, #2'),
    0x282a4: ('add', 'r0, r4, #2'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert image.disasm(0x254c4, 0x254c8)[0]['literal']['u32'] == '0xc14e1248'
    assert image.disasm(0x281c8, 0x281cc)[0]['literal']['u32'] == '0x00200100'
    branches = image.branch_candidates([0x2547c])['0x0002547c']
    assert {int(row['vma'], 16) for row in branches} == set(LITERAL_CALLERS) | set(DYNAMIC_CALLERS)
    rows = []
    for call, (load, value) in LITERAL_CALLERS.items():
        ldr = image.disasm(load, load + 4)[0]
        assert ldr['mnemonic'] == 'ldr' and ldr['operands'].startswith('r0, [pc,')
        assert ldr['literal']['u32'] == f'0x{value:08x}'
        assert image.disasm(call - 4, call)[0]['operands'] in ('r2, #4', 'r2, #0xc', 'r2, #0x28')
        rows.append({'call': image.disasm(call, call + 4)[0],
                     'code_load': ldr, 'code': f'0x{value:08x}'})
    for call in DYNAMIC_CALLERS:
        add = image.disasm(call - 8, call - 4)[0]
        assert add['operands'] == 'r0, r4, #2'
        rows.append({'call': image.disasm(call, call + 4)[0],
                     'code_load': add, 'code': '0x00200102 under unchanged r4'})
    assert all(r['code'] not in ('0x00000062', '0x62') for r in rows)
    result = {
        'scope': 'All eleven aligned direct A32 branch candidates to 0x2547c, saved-code arguments',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'sender_anchors': anchors, 'caller_rows': rows,
        'limitations': [
            'The two r4+2 cases assume the saved r4=0x200100 from this function remains unchanged.',
            'This direct-call census excludes indirect calls, rewritten runtime state, and other GUI queue senders.',
            'The code stored into the queue is not proof of delivery or of a GUI callback on the live camera.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} direct callers; no saved code 0x62')


if __name__ == '__main__':
    main()
