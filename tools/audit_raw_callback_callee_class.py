#!/usr/bin/env python3
"""Classify direct callees of one candidate raw-key callback from saved A32 bytes."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


CALLS = {
    0x6ed5c: 0x1eb20,
    0x6ed80: 0x6eb44,
    0x6ed88: 0xe1914,
    0x6ed98: 0x8d688,
    0x6eda0: 0xc97a4,
    0x6edc0: 0xc97a4,
    0x6edcc: 0x3b650,
    0x6eddc: 0xc97a4,
    0x6ede8: 0x3b650,
    0x6edf4: 0x1a360,
    0x6edf8: 0x6f158,
}

ANCHORS = {
    0xe1914: ('ldr', 'r1, [pc, #-0xc4]'),
    0xe1918: ('ldrsb', 'r0, [r1]'),
    0xe191c: ('mov', 'pc, lr'),
    0x1a360: ('ldr', 'r2, [pc, #-0x34]'),
    0x1a364: ('ldr', 'r0, [r2, #0x40]'),
    0x1a368: ('mov', 'pc, lr'),
    0x6f158: ('ldr', 'r1, [pc, #-0x1e4]'),
    0x6f15c: ('cmp', 'r0, r1'),
    0x6f160: ('mov', 'pc, lr'),
    0xc97a4: ('ldr', 'r2, [pc, #0x7f4]'),
    0xc97a8: ('ldr', 'r0, [r2, #0x40]'),
    0xc97ac: ('ldr', 'r1, [pc, #0x800]'),
    0xc97b0: ('b', '#0x37d30'),
    0x37d30: ('cmp', 'r0, r1'),
    0x37d34: ('b', '#0xf1fc'),
    0xf1fc: ('moveq', 'r0, #1'),
    0xf200: ('movne', 'r0, #0'),
    0xf204: ('bx', 'lr'),
    0x1ebe4: ('bxne', 'lr'),
    0x1ebe8: ('b', '#0x26520'),
    0x1ebec: ('b', '#0x55a8'),
    0x26520: ('mov', 'r0, #2'),
    0x26524: ('bx', 'lr'),
    0x55a8: ('mov', 'r0, #1'),
    0x55ac: ('bx', 'lr'),
    0x8d68c: ('bl', '#0x6b690'),
    0x3b650: ('push', '{r4, r5, lr}'),
    0x3b66c: ('str', 'ip, [r5, #0x24]'),
}


def fmt(value):
    return f'0x{value:08x}'


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    direct = []
    for pc, target in CALLS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert row['mnemonic'] == 'bl' and row['operands'] == f'#{hex(target)}', row
        direct.append(dict(pc=fmt(pc), target=fmt(target), instruction=row))
    assert len(direct) == 11
    anchors = []
    for pc, expected in ANCHORS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (pc, row, expected)
        anchors.append(row)
    assert image.disasm(0xe1914, 0xe1918)[0]['literal']['u32'] == fmt(0xc14c76c7)
    assert image.disasm(0x1a360, 0x1a364)[0]['literal']['u32'] == fmt(0xc140e8b4)
    assert image.disasm(0x6f158, 0x6f15c)[0]['literal']['u32'] == fmt(0xcb450)
    assert image.disasm(0xc97a4, 0xc97a8)[0]['literal']['u32'] == fmt(0xc140e8b4)
    assert image.disasm(0xc97ac, 0xc97b0)[0]['literal']['u32'] == fmt(0xc96a0)

    filter_rows = image.disasm(0x1eb20, 0x1ebf0)
    assert all(not row['mnemonic'].startswith(('str', 'stm', 'swp'))
               and row['mnemonic'] not in ('bl', 'blx') for row in filter_rows)
    assert {row['operands'] for row in filter_rows if row['mnemonic'] == 'b'} == {
        '#0x26520', '#0x55a8'}
    groups = {
        'bounded_local_read_or_compare_no_store': [
            fmt(pc) for pc in (0x6ed5c, 0x6ed88, 0x6eda0, 0x6edc0,
                               0x6eddc, 0x6edf4, 0x6edf8)],
        'transitive_predicate_not_closed_here': [fmt(0x6ed98)],
        'complex_side_effects_open': [fmt(pc) for pc in (0x6ed80, 0x6edcc, 0x6ede8)],
    }
    assert sum(map(len, groups.values())) == 11
    result = dict(scope='Eleven direct BL sites within saved 0x6eccc..0x6ee08, plus bounded local callee bodies; not full raw-to-GUI graph',
                  manifest_sha256=sha((image.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  calls=direct, anchors=anchors,
                  filter_0x1eb20=filter_rows, groups=groups,
                  limitations=[
                      'A bounded no-store local body is not proof that the entire caller path has no side effects.',
                      '0x8d688 calls 0x6b690; its transitive effects are not reclassified as pure here.',
                      '0x6eb44 and 0x3b650 have calls and/or stores; their complete transitive graph remains open.',
                      'Active callback slot, raw code, event order and physical key identity are runtime unknowns.',
                      'This does not exclude indirect calls, other registered callbacks or code outside canonical sections.'
                  ])
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('11 direct calls: 7 bounded no-store, 1 transitive predicate, 3 complex')


if __name__ == '__main__':
    main()
