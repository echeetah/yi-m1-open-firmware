#!/usr/bin/env python3
"""Read-only exact event-code gate for one C-word recompute caller."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1489cc: ('mov', 'r5, r1'),
    0x1489dc: ('ldr', 'r2, [r5, #8]'),
    0x1489e0: ('bl', '#0x148ddc'),
    0x1489e4: ('bhs', '#0x148b84'),
    0x148ddc: ('ldr', 'r0, [pc, #-0xa0]'),
    0x148de0: ('sub', 'r0, r2, r0'),
    0x148de4: ('cmp', 'r0, #0xc'),
    0x148b84: ('subs', 'r2, r2, #0x61'),
    0x148b88: ('beq', '#0x148bb4'),
    0x148b8c: ('cmp', 'r2, #1'),
    0x148b90: ('bne', '#0x148c0c'),
    0x148b94: ('ldr', 'r0, [r5, #0xc]'),
    0x148b98: ('bl', '#0x188ae0'),
    0x148b9c: ('cmp', 'r0, #0x71'),
    0x148ba0: ('bne', '#0x148bdc'),
    0x148ba4: ('bl', '#0x14e8ac'),
    0x188ae0: ('ldr', 'r0, [r0, #4]'),
    0x188ae4: ('ldr', 'r0, [r0]'),
    0x14dfb8: ('subs', 'r1, r1, #0xf'),
    0x14dfbc: ('beq', '#0x14e1e0'),
    0x14e1f0: ('bl', '#0x14e8ac'),
    0x14de8c: ('bl', '#0x14e8ac'),
    0x14e8b4: ('ldr', 'r4, [pc, #0x43c]'),
    0x14e8bc: ('add', 'r0, r4, #8'),
    0x14e8c0: ('bl', '#0x265b8'),
}


def classify(code):
    # 0x148ddc changes r0 and flags, not r2.
    remainder = (code - 0x400d0) & 0xffffffff
    out_of_range = remainder >= 12
    shifted_r2 = (code - 0x61) & 0xffffffff if out_of_range else None
    passes_code_gate = out_of_range and shifted_r2 == 1
    return dict(code=f'0x{code:08x}', remainder=f'0x{remainder:08x}',
                out_of_range=out_of_range,
                shifted_r2=(f'0x{shifted_r2:08x}' if shifted_r2 is not None else None),
                passes_code_gate=passes_code_gate)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    assert image.disasm(0x148ddc, 0x148de0)[0]['literal']['u32'] == '0x000400d0'
    assert image.disasm(0x14e8b4, 0x14e8b8)[0]['literal']['u32'] == '0xc09c1c54'
    direct = image.branch_candidates([0x14e8ac])['0x0014e8ac']
    callers = [x['vma'] for x in direct]
    assert callers == ['0x00148ba4', '0x0014de8c', '0x0014e1f0']
    cases = [classify(code) for code in (0x61, 0x62, 0x400d0, 0x400d1, 0x200102, 0x10070)]
    assert [int(x['code'], 16) for x in cases if x['passes_code_gate']] == [0x62]
    result = {
        'scope': 'Local numeric event gate of direct caller 0x148ba4, not global reachability of C writer',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'direct_branch_candidates_to_14e8ac': direct,
        'test_codes': cases,
        'additional_condition': '0x188ae0([[event+0xc]+4]) returns 0x71 before the 0x148ba4 call',
        'conclusion': 'Of these event codes, only event[+8]=0x62 reaches 0x148ba4; 0x200102, 0x400d0/1, and 0x10070 do not take this caller on the shown unmodified-code path.',
        'limitations': [
            'The 0x14de8c and 0x14e1f0 callers have separate upstream paths; no global exclusion of BLE delivery follows.',
            'A wrapper or indirect call may reach 0x14e8ac without a direct A32 branch.',
            'Nested calls may mutate the event or memory, and no runtime observation is available.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} A32 anchors; three direct callers; event 0x62 selected locally')


if __name__ == '__main__':
    main()
