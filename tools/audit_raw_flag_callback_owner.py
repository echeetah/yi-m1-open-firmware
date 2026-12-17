#!/usr/bin/env python3
"""Trace saved pointer 0x16ae4 to its conditional indirect invocation."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x16ed8, 'mov', 'r4, #0'),
    (0x16f50, 'cmp', 'r0, #1'),
    (0x16f54, 'ldreq', 'r0, [pc, #0x870]', 0x16ae4),
    (0x16f58, 'streq', 'r4, [sp, #0x58]'),
    (0x16f5c, 'streq', 'r0, [sp, #0x5c]'),
    (0x16fa0, 'add', 'r0, sp, #0x10'),
    (0x16fa4, 'bl', '#0x100660'),
    (0x16fa8, 'cmp', 'r0, #1'),
    (0x16fac, 'bne', '#0x16ffc'),
    (0x16fd0, 'add', 'r0, sp, #0x10'),
    (0x16fd4, 'bl', '#0x100708'),
    (0x100710, 'mov', 'r6, r0'),
    (0x100714, 'ldr', 'r0, [r6, #0x48]'),
    (0x100718, 'str', 'r0, [sp, #0xc]'),
    (0x10071c, 'ldr', 'r0, [r6, #0x4c]'),
    (0x100720, 'str', 'r0, [sp, #8]'),
    (0x100a64, 'ldr', 'r0, [sp, #0xc]'),
    (0x100a68, 'movs', 'r5, r0'),
    (0x100a6c, 'movne', 'r0, r6'),
    (0x100a70, 'blxne', 'r5'),
    (0x100a74, 'ldr', 'r0, [sp, #8]'),
    (0x100a78, 'movs', 'r5, r0'),
    (0x100a7c, 'beq', '#0x100a8c'),
    (0x100a80, 'mov', 'r0, r6'),
    (0x100a84, 'blx', 'r5'),
    (0x100a88, 'mov', 'r4, r0'),
    (0x100a8c, 'cmp', 'r4, #0'),
    (0x100a90, 'bne', '#0x100acc'),
    (0x100aa4, 'bl', '#0x2f3a24'),
    (0x100aac, 'beq', '#0x100acc'),
    (0x100ac8, 'beq', '#0x100a50'),
    (0x16af4, 'cmp', 'r0, #0xe'),
    (0x16af8, 'moveq', 'r0, #1'),
    (0x16afc, 'b', '#0x140ac'),
    (0x140ac, 'movne', 'r0, #0'),
]
GUI_TARGETS = [0x32364c, 0x3224d0, 0x253b4, 0x14e3ac,
               0x1499bc, 0x186118, 0x149c20]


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
    # The pointer copied into [sp+8] is not directly overwritten before its load.
    setup = im.disasm(0x100708, 0x100a78)
    stack8_stores = [r for r in setup if r['mnemonic'].startswith(('str', 'stm'))
                     and '[sp, #8]' in r['operands']]
    assert [int(r['vma'], 16) for r in stack8_stores] == [0x100720]
    config48_stores = [r for r in im.disasm(0x16f58, 0x16fd8)
                       if r['mnemonic'].startswith(('str', 'stm')) and '[sp, #0x58]' in r['operands']]
    assert [int(r['vma'], 16) for r in config48_stores] == [0x16f58]
    stackc_stores = [r for r in im.disasm(0x100708, 0x100a68)
                     if r['mnemonic'].startswith(('str', 'stm')) and '[sp, #0xc]' in r['operands']]
    assert [int(r['vma'], 16) for r in stackc_stores] == [0x100718]
    direct = im.branch_candidates(GUI_TARGETS)
    local_gui_edges = {target: [r for r in rows if 0x100a64 <= int(r['vma'], 16) < 0x100af4]
                       for target, rows in direct.items()}
    assert all(not rows for rows in local_gui_edges.values())
    data = dict(
        scope='Conditional saved pointer 0x16ae4 through one config object to the immediate 0x100708 indirect call and local result branch.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors, stack8_direct_stores_before_use=stack8_stores,
        config_plus48_direct_stores_before_submission=config48_stores,
        other_callback_stackc_direct_stores_before_use=stackc_stores,
        direct_known_gui_edges_in_immediate_continuation=local_gui_edges,
        windows={
            'pointer_config': im.disasm(0x16ed0, 0x16f60),
            'config_submission': im.disasm(0x16f9c, 0x16fd8),
            'indirect_setup': im.disasm(0x100708, 0x100724),
            'indirect_call_and_continuation': im.disasm(0x100a64, 0x100af4),
        },
        derived={
            'config_relative_pointer_offset': '0x4c (sp+0x5c minus config base sp+0x10)',
            'config_relative_other_callback_offset': '0x48 (sp+0x58 minus config base sp+0x10), initialized to zero on the same EQ path',
            'return_0x0f_of_input_api': '0x16ae4 transforms to callback return 0',
            'callback_return_zero': '0x100a90 does not take BNE; it enters 0x100a94 checks, possibly looping at 0x100ac8',
        },
        limitations=[
            'The pointer is installed only if 0x55548 returns 1 and 0x100660 returns 1 before 0x100708.',
            'On the selected saved path +0x48 starts zero, so the earlier callback is skipped unless an alias or callee changes it before the copy; this is not a global no-call proof.',
            'Helpers of the zero-result branch may have side effects outside this bounded check.',
            'The config object may be modified through aliases; direct stack store check is not an alias proof.',
            'The immediate continuation has no direct branch to seven known GUI entries; nested or indirect paths are not excluded.',
            'No runtime camera state or physical key identity has been measured.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('0x16ae4 pointer registration and immediate indirect call verified')


if __name__ == '__main__':
    main()
