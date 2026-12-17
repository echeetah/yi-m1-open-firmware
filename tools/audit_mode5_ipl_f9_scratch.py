#!/usr/bin/env python3
"""Trace the selected IPL NAND-init f9 branch to its first scratch pointer."""

import json
from pathlib import Path
import sys

import capstone

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, sha, u32, window


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    thumb = capstone.CS_MODE_THUMB
    groups = {
        'status1_nand_init': window(blob, 0x2300a2f2, 0x2300a338, thumb),
        'controller_reset': window(blob, 0x2300a08e, 0x2300a0c0, thumb),
        'controller_register_writes': window(blob, 0x23004fea, 0x2300501c, thumb),
        'f9_wrapper': window(blob, 0x23008dbc, 0x23008de4, thumb),
        'f9_dispatch': window(blob, 0x23008b32, 0x23008c5e, thumb),
        'f9_selected_setup': window(blob, 0x23006ac8, 0x23006b5a, thumb),
        'post_f9_guard': window(blob, 0x23009d1a, 0x23009d32, thumb),
    }
    init = groups['status1_nand_init']
    reset = groups['controller_reset']
    regs = groups['controller_register_writes']
    wrapper = groups['f9_wrapper']
    dispatch = groups['f9_dispatch']
    setup = groups['f9_selected_setup']
    guard = groups['post_f9_guard']
    check(init, 0x2300a300, 'bl', '#0x2300a08e')
    check(init, 0x2300a312, 'movs', 'r0, #0xf9')
    check(init, 0x2300a314, 'bl', '#0x23008dbc')
    check(init, 0x2300a322, 'movs', 'r0, #1')
    check(init, 0x2300a324, 'bl', '#0x23009d1a')
    check(reset, 0x2300a0a8, 'bl', '#0x23004fea')
    assert check(reset, 0x2300a0b6, 'ldr', 'r1, [pc, #0x74]')['literal']['value'] == '0x21801004'
    check(reset, 0x2300a0ba, 'strh', 'r0, [r1]')
    assert check(regs, 0x23004fee, 'ldr', 'r1, [pc, #0x1e8]')['literal']['value'] == '0x21801000'
    check(regs, 0x23004ff8, 'strh', 'r0, [r1]')
    check(wrapper, 0x23008dcc, 'ldr', 'r2, [pc, #0x228]')
    check(wrapper, 0x23008dce, 'movs', 'r1, #0xf9')
    check(wrapper, 0x23008dd0, 'strb', 'r1, [r2, #0xc]')
    check(wrapper, 0x23008dd2, 'bl', '#0x23008b32')
    assert check(wrapper, 0x23008dcc, 'ldr', 'r2, [pc, #0x228]')['literal']['value'] == '0x2300ee50'
    check(dispatch, 0x23008b8c, 'ldrb', 'r0, [r4, #0xc]')
    check(dispatch, 0x23008b90, 'bhs', '#0x23008ba4')
    check(dispatch, 0x23008ba4, 'cmp', 'r0, #0xf9')
    check(dispatch, 0x23008bb8, 'beq', '#0x23008c24')
    check(dispatch, 0x23008c24, 'movs', 'r0, #0')
    check(dispatch, 0x23008c26, 'bl', '#0x23006ac8')
    assert check(setup, 0x23006b52, 'ldr', 'r1, [pc, #0x1ec]')['literal']['value'] == '0x2300dd20'
    assert check(setup, 0x23006b54, 'ldr', 'r2, [pc, #0x1dc]')['literal']['value'] == '0x2300d304'
    check(setup, 0x23006b56, 'str', 'r1, [r2, #4]')
    check(guard, 0x23009d28, 'lsls', 'r1, r1, #0x19')
    check(guard, 0x23009d2a, 'bmi', '#0x23009da8')
    assert u32(blob, 0x2300d308) == 0x2300dd20
    parent = Path(__file__).with_name('audit_mode5_ipl_plus4_callback.py')
    predecessor = out.parent/'mode5-ipl-plus4-callback-257.json'
    result = {
        'scope': 'conditional status1 NAND-init path through f9 dispatch to first controller scratch pointer; no claim of a completed read or global lack of shadow writes',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'parent_auditor_sha256': sha(parent.read_bytes()),
        'prior_evidence_sha256': sha(predecessor.read_bytes()),
        'windows': groups,
        'derived': {'software_dispatch_code': '0xf9',
                    'selected_6ac8_argument': '0',
                    'first_controller_pointer_store': '[0x2300d304+4] = 0x2300dd20',
                    'initial_0x2300d308': '0x2300dd20',
                    'shadow_target': '0x5ffe0000..0x5ffe04a0 (different range)'},
        'limits': [
            'This selected path requires status1, normal returns, f9 command byte surviving earlier branches, and unknown controller responses.',
            'The 6ac8 body continues through more code and nested calls after the first pointer store; this is not a full writer or destination census.',
            'MMIO writes at 0x21801000/04 are hardware effects whose DMA/read consequences are unknown.',
            'No actual NAND read, boot shadow content, power-cycle persistence, or mode5 backend was observed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
