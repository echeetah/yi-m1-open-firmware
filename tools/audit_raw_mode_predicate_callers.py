#!/usr/bin/env python3
"""Check how the raw-callback path consumes 0x6b690 cases 0/1."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x6ed80, 'bl', '#0x6eb44'),
    (0x6ed84, 'b', '#0x6ed60'),
    (0x6ed60, 'mov', 'r4, r0'),
    (0x6eb78, 'mov', 'r0, #0'),
    (0x6eb7c, 'bl', '#0x6b690'),
    (0x6eb80, 'cmp', 'r0, #1'),
    (0x6eb84, 'beq', '#0x6eb94'),
    (0x6eb88, 'bl', '#0xc97a4'),
    (0x6eb90, 'bne', '#0x6ec4c'),
    (0x6ec18, 'bl', '#0x665e0'),
    (0x6ec24, 'bl', '#0x6d214'),
    (0x6d21c, 'mov', 'r0, #0'),
    (0x6d220, 'bl', '#0x6b690'),
    (0x6d224, 'cmp', 'r0, #1'),
    (0x6d228, 'moveq', 'r4, #0xf'),
    (0x6ecbc, 'mov', 'r0, #1'),
    (0x6ecc0, 'bl', '#0x6f088'),
    (0x6ecc4, 'bne', '#0x6ec4c'),
    (0x6ecc8, 'b', '#0x11cc8'),
    (0x6f08c, 'bl', '#0x6b690'),
    (0x6f090, 'cmp', 'r0, #0'),
    (0x6ec4c, 'mov', 'r0, #2'),
    (0x11cc8, 'mov', 'r0, #0'),
    (0x6ed94, 'mov', 'r0, #0'),
    (0x6ed98, 'bl', '#0x8d688'),
]

WINDOWS = [
    ('raw_callback_local', 0x6eccc, 0x6ee08),
    ('caller_local', 0x6eb44, 0x6ecc8),
    ('case_1_wrapper', 0x6f088, 0x6f098),
    ('case_0_count_wrapper', 0x6d214, 0x6d258),
    ('case_0_1_leaves', 0x6b6b8, 0x6b700),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    windows = []
    for label, start, end in WINDOWS:
        rows = im.disasm(start, end)
        direct_stores = [r for r in rows if r['mnemonic'].startswith(('str', 'stm', 'swp'))]
        assert not direct_stores, (label, direct_stores)
        windows.append(dict(label=label, start=f'0x{start:08x}',
                            end_exclusive=f'0x{end:08x}', instruction_count=len(rows),
                            direct_stores=direct_stores,
                            branches=[r for r in rows if r['mnemonic'].startswith('b')]))
    data = dict(
        scope='Saved A32 local code at the raw callback and its 0x6eb44/0x6b690 path; not a transitive no-side-effects proof.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        windows=windows,
        findings=[
            'The 0x6eb7c result is compared to 1: equal enters 0x6eb94, otherwise 0xc97a4 decides whether that same block is entered or status 2 returned.',
            'A later case-0 result at 0x6d220 changes the local r4 count limit to 15 only when it equals 1.',
            'At 0x6ecbc the case-1 predicate is compared to zero by 0x6f088; nonzero returns status 2, zero takes the status-0 return at 0x11cc8.',
            'The raw callback at 0x6ed80 propagates 0x6eb44 result into its own r4 return value.',
            'No direct str/stm/swp occurs in the five audited local windows, but calls within them can have side effects.',
        ],
        limitations=[
            'The 0x6eb44 body calls many other functions; their transitive effects, interrupt effects, and runtime RAM values are not excluded.',
            'The raw halfword, the active RAM callback, physical key identity, and GUI_event[+8] are not linked by this result.',
            'No claim is made that return status 0 or 2 has any particular GUI meaning.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw mode predicate callers: local A32 anchors and no-local-store windows verified')


if __name__ == '__main__':
    main()
