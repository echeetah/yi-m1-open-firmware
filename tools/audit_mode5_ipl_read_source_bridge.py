#!/usr/bin/env python3
"""Trace the status-1 IPL NAND-read destination into the command source slot."""

import json
from pathlib import Path
import sys

import capstone

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, offset, sha, window


TARGET = 0x23008de4


def direct_calls(blob):
    rows = []
    for mode, stride, label in ((capstone.CS_MODE_ARM, 4, 'arm'),
                                (capstone.CS_MODE_THUMB, 2, 'thumb')):
        md = capstone.Cs(capstone.CS_ARCH_ARM, mode)
        for address in range(0x23000000, 0x2300d800, stride):
            ins = next(md.disasm(blob[offset(address):offset(address)+4], address), None)
            if ins and ins.mnemonic.startswith('bl') and ins.op_str == f'#0x{TARGET:x}':
                rows.append(dict(vma=f'0x{address:08x}', mode=label, mnemonic=ins.mnemonic,
                                 bytes_hex=ins.bytes.hex()))
    return rows


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    arm = capstone.CS_MODE_ARM
    thumb = capstone.CS_MODE_THUMB
    groups = {
        'main_callback_invocation': window(blob, 0x23000484, 0x23000498, arm),
        'status1_callback': window(blob, 0x2300437c, 0x230043a0, arm),
        'read_dispatch': window(blob, 0x23009766, 0x2300979a, thumb),
        'wrapper_entry_and_first_call': window(blob, 0x230095aa, 0x230095f2, thumb),
        'wrapper_second_call': window(blob, 0x23009620, 0x23009630, thumb),
        'wrapper_third_call': window(blob, 0x23009740, 0x23009752, thumb),
        'command_buffer_setter': window(blob, 0x23008de4, 0x23008e28, thumb),
    }
    main = groups['main_callback_invocation']
    callback = groups['status1_callback']
    dispatch = groups['read_dispatch']
    first = groups['wrapper_entry_and_first_call']
    second = groups['wrapper_second_call']
    third = groups['wrapper_third_call']
    setter = groups['command_buffer_setter']
    assert check(main, 0x23000488, 'ldr', 'r5, [pc, #0x100]')['literal']['value'] == '0x2300f700'
    check(main, 0x23000490, 'mov', 'r0, r5')
    check(main, 0x23000494, 'blx', 'r1')
    check(callback, 0x23004380, 'mov', 'r5, r0')
    check(callback, 0x2300438c, 'mov', 'r3, r5')
    check(callback, 0x2300439c, 'blx', '#0x23009766')
    check(dispatch, 0x23009770, 'str', 'r3, [sp, #0xc]')
    check(dispatch, 0x2300978c, 'ldr', 'r2, [sp, #0xc]')
    check(dispatch, 0x23009792, 'bl', '#0x230095aa')
    check(first, 0x230095b2, 'str', 'r2, [sp, #0x24]')
    check(first, 0x230095e8, 'ldr', 'r2, [sp, #0x24]')
    for group, addr in ((first, 0x230095ee), (second, 0x2300962c),
                        (third, 0x2300974e)):
        check(group, addr, 'bl', '#0x23008de4')
    check(second, 0x23009626, 'ldr', 'r2, [sp, #0x24]')
    check(third, 0x23009748, 'ldr', 'r2, [sp, #0x24]')
    assert check(setter, 0x23008dee, 'ldr', 'r4, [pc, #0x208]')['literal']['value'] == '0x2300ee50'
    check(setter, 0x23008dec, 'str', 'r2, [sp, #4]')
    check(setter, 0x23008df4, 'ldr', 'r3, [sp, #4]')
    check(setter, 0x23008df6, 'str', 'r3, [r4, #8]')
    check(setter, 0x23008e0e, 'ldr', 'r3, [r4, #8]')
    check(setter, 0x23008e12, 'lsls', 'r1, r1, #9')
    check(setter, 0x23008e16, 'str', 'r3, [r4, #8]')
    callers = direct_calls(blob)
    assert [(x['mode'], x['vma']) for x in callers] == [
        ('thumb', '0x230095ee'), ('thumb', '0x2300962c'), ('thumb', '0x2300974e')]
    predecessor = out.parent/'mode5-ipl-scratch-copy-259.json'
    result = {
        'scope': 'conditional status1 boot callback -> IPL read wrapper -> direct setter of command source; no completed NAND transfer or shadow readback claim',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(predecessor.read_bytes()),
        'windows': groups,
        'aligned_direct_calls_to_8de4': callers,
        'conditional_register_chain': [
            'main r0=0x2300f700 -> status1 callback r5/r3',
            '0x23009766 saves r3 and passes it as r2 to 0x230095aa on its selected branch',
            '0x230095aa saves r2 to sp+0x24 and reloads it at three direct calls to 0x23008de4',
            '0x23008de4 stores input r2 in [0x2300ee50+8], then increments that slot by 0x200 per successful loop iteration',
        ],
        'limits': [
            'Boot status1, success branch 0x2300978c, normal returns, and stable stack are conditional, not measured.',
            'The aligned ARM/Thumb call scan does not exclude indirect calls or computed addresses.',
            'Other writers of 0x2300ee58 and a coherent route to the copy block at 0x23008ada are not exhausted.',
            'No NAND completion, transfer to 0x5ffe0000, persistence, or backend5 execution is established.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
