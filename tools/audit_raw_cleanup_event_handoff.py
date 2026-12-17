#!/usr/bin/env python3
"""Read-only audit of the raw-callback cleanup event handoff."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x100ae0, 'ldrb', 'r0, [r6, #0x1c]'),
    (0x100ae4, 'mov', 'r3, #1'),
    (0x100ae8, 'bl', '#0x3502d4'),
    (0x100aec, 'bl', '#0xffbc8'),
    (0x3502d4, 'mov', 'r2, #0'),
    (0x3502d8, 'mov', 'r1, #3'),
    (0x3502dc, 'mov', 'pc, lr'),
    (0xffbc8, 'str', 'lr, [sp, #-4]!'),
    (0xffbd0, 'cmp', 'r1, #4'),
    (0xffbd4, 'bne', '#0xffbfc'),
    (0xffbfc, 'subs', 'r0, r0, #0'),
    (0xffc00, 'moveq', 'r0, #9'),
    (0xffc08, 'subs', 'r0, r0, #2'),
    (0xffc0c, 'moveq', 'r0, #0xb'),
    (0xffc14, 'cmp', 'r0, #1'),
    (0xffc18, 'movne', 'r0, #0xa'),
    (0xffc1c, 'moveq', 'r0, #0xe'),
    (0xffc20, 'mov', 'r2, r3'),
    (0xffc24, 'mov', 'r1, ip'),
    (0xffc28, 'bl', '#0x2ef0f4'),
    (0xffc2c, 'b', '#0xdb84'),
    (0x3b459c, 'mov', 'sl, r1'),
    (0x3b45a0, 'mov', 'r7, r0'),
    (0x3b45a4, 'mov', 'pc, lr'),
    (0x2ef0f8, 'bl', '#0x3b459c'),
    (0x2ef1f4, 'mov', 'r0, r7'),
    (0x2ef1f8, 'cmp', 'r0, #0x1d'),
    (0x2ef200, 'add', 'r1, pc, #4'),
    (0x2ef204, 'ldrb', 'r1, [r1, r0]'),
    (0x2ef208, 'add', 'pc, pc, r1, lsl #2'),
    (0x2ef2e4, 'cmp', 'sl, #1'),
    (0x2ef2e8, 'bne', '#0x2ef308'),
    (0x2ef308, 'bl', '#0x408828'),
    (0x2ef30c, 'b', '#0x2ef25c'),
    (0x2ef360, 'cmp', 'sl, #1'),
    (0x2ef364, 'bne', '#0x2ef390'),
    (0x2ef390, 'bl', '#0x408828'),
    (0x2ef398, 'b', '#0x2ef45c'),
]


def map_byte(value):
    # Exact unsigned-byte path at 0xffbfc..0xffc1c when r1 != 4.
    return {0: 9, 2: 11, 3: 14}.get(value, 10)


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
    assert im.disasm(0xdb84, 0xdb88)[0]['operands'] == 'r0, #0'

    table = []
    for code in sorted(set(map(map_byte, range(256)))):
        offset = im.read(0x2ef20c + code, 1)[0]
        target = 0x2ef210 + 4 * offset
        assert target == (0x2ef2d8 if code == 9 else 0x2ef350)
        table.append(dict(code=code, table_vma=f'0x{0x2ef20c+code:08x}',
                          offset=offset, target=f'0x{target:08x}'))
    assert [map_byte(v) for v in (0, 1, 2, 3, 255)] == [9, 10, 11, 14, 10]

    # The selected sl=0 local blocks have fixed direct branches before common exit.
    selected = [(0x2ef2d8, 0x2ef30c), (0x2ef350, 0x2ef398)]
    selected_rows = [dict(start=f'0x{a:08x}', end_exclusive=f'0x{b:08x}',
                          rows=im.disasm(a, b)) for a, b in selected]
    assert not any(r['mnemonic'] in ('bl', 'blx', 'b', 'bx') and
                   any(t in r['operands'] for t in ('#0x1499bc', '#0x149c20', '#0x186118', '#0x14fe54'))
                   for window in selected_rows for r in window['rows'])
    data = dict(
        scope='Saved A32 direct continuation of 0x100708 cleanup through 0xffbc8; no firmware/runtime execution.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        callsite=im.disasm(0x100acc, 0x100af8),
        mapping_body=im.disasm(0xffbc8, 0xffc30),
        byte_partition=[dict(input='0', code=9), dict(input='2', code=11),
                        dict(input='3', code=14), dict(input='other unsigned bytes', code=10)],
        switch_table=table,
        state_machine_entry=im.disasm(0x2ef0f4, 0x2ef150),
        switch_dispatch=im.disasm(0x2ef1f4, 0x2ef20c),
        selected_cases=selected_rows,
        shared_exits=im.disasm(0x2ef25c, 0x2ef264) + im.disasm(0x2ef394, 0x2ef39c)
                     + im.disasm(0x2ef45c, 0x2ef490),
        limitations=[
            'The 0x2ef0f4 state machine has earlier helper calls and branches; table targets apply when execution reaches 0x2ef1f4.',
            'sl=0 follows the saved r1=0 through ordinary callee-saved register behavior; unknown corruption or alias effects are not modeled.',
            'No direct GUI call in selected blocks does not exclude side effects of their callees or indirect entry.',
            'No live camera state, physical-button identity, or GUI event delivery is established.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw cleanup event handoff verified')


if __name__ == '__main__':
    main()
