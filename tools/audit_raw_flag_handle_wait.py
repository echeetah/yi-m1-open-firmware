#!/usr/bin/env python3
"""Bounded audit of two raw-event handles and direct mode-0x20 wait callers."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1f4b0, 'mov', 'r4, #0'),
    (0x1f4b4, 'mov', 'r5, r4'),
    (0x1f4c8, 'mov', 'r6, #8'),
    (0x1f5b8, 'str', 'r5, [sp, #0xa8]'),
    (0x1f5bc, 'str', 'r6, [sp, #0xa4]'),
    (0x1f5c4, 'bl', '#0x195690'),
    (0x1f5c8, 'ldr', 'r1, [pc, #0xbf0]', 0xc140e610),
    (0x1f5cc, 'str', 'r0, [r1]'),
    (0x1f5e8, 'str', 'r5, [sp, #0x94]'),
    (0x1f5ec, 'str', 'r6, [sp, #0x90]'),
    (0x1f5f4, 'bl', '#0x195690'),
    (0x1f5f8, 'ldr', 'r1, [pc, #0xbc4]', 0xc140e614),
    (0x1f5fc, 'str', 'r0, [r1]'),
    (0x19569c, 'bics', 'r0, r0, #9'),
    (0x195700, 'str', 'r4, [r5, #8]'),
    (0x195704, 'str', 'r0, [r5, #0x10]'),
    (0x195710, 'str', 'r0, [r5, #0x14]'),
    (0x195758, 'mov', 'r0, r4'),
    (0x1e800, 'ldr', 'r2, [pc, #0x620]', 0x00440a94),
    (0x1e834, 'ldr', 'r0, [r0, #8]'),
    (0x1e82c, 'ldr', 'r3, [pc, #0x5f8]', 0xc140e610),
    (0x1e84c, 'ldreq', 'r0, [pc, #0x5dc]', 0xc140e614),
    (0x1e870, 'tst', 'r6, #0x20'),
    (0x1e884, 'mov', 'r1, #0x10'),
    (0x1e8a0, 'mov', 'r1, #0x20'),
    (0x1e8a4, 'bl', '#0x1ee58'),
    (0x1e8a8, 'moveq', 'r0, #0xf'),
    (0x1e8ac, 'beq', '#0x1eaf0'),
    (0x1ee5c, 'bl', '#0x1959d4'),
    (0x1ee60, 'cmp', 'r0, #0'),
]
MODE20_CALLS = [0x16af0, 0x507a0, 0x50c34, 0x50cb4, 0x510bc, 0x52f74, 0xb20ac]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for item in ANCHORS:
        address, mnemonic, operands = item[:3]
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if len(item) == 4:
            assert int(row['literal']['u32'], 16) == item[3], row
        anchors.append(row)
    assert im.u32(0x440a94 + 8) == 1
    assert im.u32(0x440a94 + 12 + 8) == 2
    callers = []
    for address in MODE20_CALLS:
        row = im.disasm(address, address + 4)[0]
        prev = im.disasm(address - 4, address)[0]
        assert (row['mnemonic'], row['operands']) == ('bl', '#0x1e7c8'), row
        assert (prev['mnemonic'], prev['operands']) == ('mov', 'r0, #0x20'), prev
        callers.append(dict(call=row, preceding_flag=prev,
                            window=im.disasm(address - 0x30, address + 4)))
    data = dict(
        scope='Saved direct handle creation, per-slot selector and seven direct mode-0x20 callers; not an exhaustive indirect-call or runtime-waiter census.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        selector_table=im.span(0x440a94, 24),
        selector_slot0=1, selector_slot1=2,
        anchors=anchors, mode20_callers=callers,
        windows={
            'handle_creation': im.disasm(0x1f5ac, 0x1f60c),
            'create_api': im.disasm(0x195690, 0x195760),
            'mode20_wait': im.disasm(0x1e870, 0x1e8b0),
        },
        derived={
            'slot0_handle_address': '0xc140e610',
            'slot1_handle_address': '0xc140e614',
            'direct_mode20_callsite_count': len(callers),
            'fixed_slot0_callers_per_prior_census': [f'0x{x:08x}' for x in MODE20_CALLS[:5]],
            'runtime_slot_callers_per_prior_census': [f'0x{x:08x}' for x in MODE20_CALLS[5:]],
            'mask20_success_return': '0x0000000f, conditional on earlier gates and 0x1959d4 returning 0 at the second wait',
        },
        limitations=[
            'Creation can fail; neither actual RAM handle nor active waiter state has been observed.',
            'A mode-0x20 caller may return via an earlier wait for mask 0x10 or other gate rather than the mask-0x20 branch.',
            'The seven calls are known direct A32 calls with immediate r0=0x20, not all possible indirect or computed callers.',
            'The five fixed-slot-0 and two runtime-slot labels rely on the separately verified 28-callsite census.',
            'No direct GUI_event[+8]=0x400d0/1 or current_descriptor+0x414 edge follows from handle sharing alone.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw flag handles and seven direct mode-0x20 callers verified')


if __name__ == '__main__':
    main()
