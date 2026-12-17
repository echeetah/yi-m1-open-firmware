#!/usr/bin/env python3
"""Correct the IPL status-1 f700 read path: classifier selects direct 9766 dispatch."""

import json
from pathlib import Path
import sys

import capstone

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, sha, window


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    arm, thumb = capstone.CS_MODE_ARM, capstone.CS_MODE_THUMB
    groups = {
        'main_callback_call': window(blob, 0x23000484, 0x23000498, arm),
        'post_read_main': window(blob, 0x23000498, 0x230004d4, arm),
        'status1_callback': window(blob, 0x2300437c, 0x230043a4, arm),
        'header_check': window(blob, 0x2300283c, 0x23002878, arm),
        'classifier': window(blob, 0x23004ec0, 0x23004ede, thumb),
        'read_router': window(blob, 0x23009766, 0x230097dc, thumb),
        'command_dispatch': window(blob, 0x23008b64, 0x23008bce, thumb),
    }
    main_rows = groups['main_callback_call']
    post = groups['post_read_main']
    cb = groups['status1_callback']
    header = groups['header_check']
    cls = groups['classifier']
    router = groups['read_router']
    dispatch = groups['command_dispatch']
    assert check(main_rows, 0x23000488, 'ldr', 'r5, [pc, #0x100]')['literal']['value'] == '0x2300f700'
    check(main_rows, 0x2300048c, 'ldr', 'r1, [sp, #0x1c]')
    check(main_rows, 0x23000490, 'mov', 'r0, r5')
    check(main_rows, 0x23000494, 'blx', 'r1')
    check(post, 0x23000498, 'mov', 'r0, r5')
    check(post, 0x2300049c, 'bl', '#0x2300283c')
    check(post, 0x230004a4, 'beq', '#0x230004b8')
    check(post, 0x230004c4, 'mov', 'r0, r5')
    check(post, 0x230004c8, 'bl', '#0x230000cc')
    check(header, 0x23002840, 'ldr', 'r1, [ip]')
    assert check(header, 0x23002844, 'ldr', 'r2, [pc, #0x34]')['literal']['value'] == '0x49455040'
    check(header, 0x23002848, 'cmp', 'r1, r2')
    check(header, 0x23002858, 'ldr', 'r1, [ip, #8]')
    check(header, 0x2300285c, 'cmp', 'r1, #0x20')
    check(cb, 0x23004380, 'mov', 'r5, r0')
    check(cb, 0x2300438c, 'mov', 'r3, r5')
    check(cb, 0x23004390, 'mov', 'r2, #2')
    check(cb, 0x23004394, 'mov', 'r1, #0')
    check(cb, 0x23004398, 'mov', 'r0, r1')
    check(cb, 0x2300439c, 'blx', '#0x23009766')
    check(cls, 0x23004ec6, 'lsls', 'r1, r1, #0x1c')
    check(cls, 0x23004eca, 'blo', '#0x23004ed4')
    check(cls, 0x23004ece, 'lsls', 'r1, r1, #0x1e')
    check(cls, 0x23004ed2, 'blo', '#0x23004ed8')
    check(cls, 0x23004ed8, 'movs', 'r1, #0')
    check(cls, 0x23004eda, 'adds', 'r0, r1, #0')
    check(router, 0x23009774, 'ldr', 'r0, [sp, #0xc]')
    check(router, 0x23009776, 'bl', '#0x23004ec0')
    check(router, 0x2300977a, 'cmp', 'r0, #0')
    check(router, 0x2300977c, 'beq', '#0x2300979a')
    check(router, 0x23009792, 'bl', '#0x230095aa')
    check(router, 0x2300979a, 'cmp', 'r7, #1')
    check(router, 0x2300979c, 'bne', '#0x230097a4')
    check(router, 0x230097a4, 'movs', 'r5, #0x20')
    check(router, 0x230097a6, 'strb', 'r5, [r4, #0xc]')
    check(router, 0x230097a8, 'ldr', 'r5, [sp, #0xc]')
    check(router, 0x230097aa, 'str', 'r5, [r4, #8]')
    check(router, 0x230097ac, 'ldr', 'r5, [sp, #8]')
    check(router, 0x230097ae, 'str', 'r5, [r4]')
    check(router, 0x230097b0, 'ldr', 'r5, [sp, #0x10]')
    check(router, 0x230097b2, 'str', 'r5, [r4, #4]')
    check(router, 0x230097b8, 'bl', '#0x23008b32')
    check(router, 0x230097c6, 'ldr', 'r5, [r4, #8]')
    check(router, 0x230097ca, 'lsls', 'r1, r1, #9')
    check(router, 0x230097cc, 'adds', 'r5, r5, r1')
    check(router, 0x230097ce, 'str', 'r5, [r4, #8]')
    check(router, 0x230097d4, 'ldr', 'r5, [sp, #8]')
    check(router, 0x230097d8, 'blo', '#0x230097b8')
    check(dispatch, 0x23008b92, 'cmp', 'r0, #0x20')
    check(dispatch, 0x23008b94, 'beq', '#0x23008bc8')
    check(dispatch, 0x23008bc8, 'bl', '#0x23007b28')
    assert 0x10000000 <= 0x2300f700 < 0x40000000
    prior = out.parent/'mode5-ipl-main-read-pio-262.json'
    result = {
        'scope': 'correction of status-1 f700 routing; direct command-0x20 setup bypasses 95aa and 8de4',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'windows': groups,
        'derived': {
            'callback_arguments_after_normal_4808_return': {'r0': 0, 'r1': 0, 'r2': 2, 'r3': '0x2300f700'},
            'classifier_result_for_r3': 0,
            'selected_branch': '0x2300977c -> 0x2300979a -> 0x230097a4 -> 0x230097b8',
            'command': '0x20',
            'buffer': '0x2300f700',
            'pages_on_normal_success': 2,
            'second_page_buffer_on_normal_success': '0x2300f900',
            'bypassed_call': '0x23009792 -> 0x230095aa',
            'post_read_consumers_on_valid_header': ['0x2300283c', '0x230000cc'],
        },
        'limits': [
            'Status 1 and normal return of the callback and 4808 are runtime assumptions, not measured on camera.',
            'The callback pointer must remain the saved status-1 callback, and the command buffer must not be asynchronously changed.',
            'Reaching 7b28 PIO tail and controller success are separate conditions; no shadow/NVRAM/backend5 conclusion follows.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
