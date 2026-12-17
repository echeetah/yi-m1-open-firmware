#!/usr/bin/env python3
"""Trace the runtime page-index selection used by the IPL map read."""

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
    rea_9a20_hex = ('10b50020fbf7f8fe002806d00120fbf7f3fe002801d0bf4819e0bf4a5168bf4a1078'
                     'c1404c1c2404240c0be0bc4a1168201cfbf733ff002801d1201c07e001342404240c'
                     'b74908888442efd3b14810bd')
    assert blob[0xda20:0xda20+80].hex() == rea_9a20_hex
    thumb = capstone.CS_MODE_THUMB
    groups = {
        'init_map_pointer': window(blob, 0x2300a08e, 0x2300a0aa, thumb),
        'page_choice': window(blob, 0x23009a20, 0x23009a70, thumb),
        'controller_map_read': window(blob, 0x23005818, 0x23005870, thumb),
        'map_membership': window(blob, 0x230058bc, 0x23005912, thumb),
        'selected_index_consumer': window(blob, 0x23009f0a, 0x23009f3e, thumb),
    }
    init, choice, read, membership, consumer = (groups[k] for k in groups)
    assert u32(blob, 0x2300d304) == 0x2300d480
    assert check(init, 0x2300a092, 'ldr', 'r4, [pc, #0x90]')['literal']['value'] == '0x2300d304'
    assert check(init, 0x2300a0a4, 'ldr', 'r0, [pc, #0x80]')['literal']['value'] == '0x2300d480'
    check(init, 0x2300a0a6, 'str', 'r0, [r4]')
    check(choice, 0x23009a24, 'bl', '#0x23005818')
    check(choice, 0x23009a2a, 'beq', '#0x23009a3a')
    check(choice, 0x23009a2e, 'bl', '#0x23005818')
    check(choice, 0x23009a34, 'beq', '#0x23009a3a')
    assert check(choice, 0x23009a36, 'ldr', 'r0, [pc, #0x2fc]')['literal']['value'] == '0x0000ffff'
    assert check(choice, 0x23009a3a, 'ldr', 'r2, [pc, #0x2fc]')['literal']['value'] == '0x2300ee48'
    check(choice, 0x23009a3c, 'ldr', 'r1, [r2, #4]')
    assert check(choice, 0x23009a3e, 'ldr', 'r2, [pc, #0x2fc]')['literal']['value'] == '0x2300f6dd'
    check(choice, 0x23009a40, 'ldrb', 'r0, [r2]')
    check(choice, 0x23009a42, 'lsrs', 'r1, r0')
    check(choice, 0x23009a44, 'adds', 'r4, r1, #1')
    check(choice, 0x23009a46, 'lsls', 'r4, r4, #0x10')
    check(choice, 0x23009a48, 'lsrs', 'r4, r4, #0x10')
    assert check(choice, 0x23009a4c, 'ldr', 'r2, [pc, #0x2f0]')['literal']['value'] == '0x2300d304'
    check(choice, 0x23009a4e, 'ldr', 'r1, [r2]')
    check(choice, 0x23009a50, 'adds', 'r0, r4, #0')
    check(choice, 0x23009a52, 'bl', '#0x230058bc')
    check(choice, 0x23009a58, 'bne', '#0x23009a5e')
    check(choice, 0x23009a5a, 'adds', 'r0, r4, #0')
    assert check(choice, 0x23009a64, 'ldr', 'r1, [pc, #0x2dc]')['literal']['value'] == '0x2300eef4'
    check(choice, 0x23009a66, 'ldrh', 'r0, [r1]')
    check(choice, 0x23009a6a, 'blo', '#0x23009a4c')
    assert check(read, 0x23005822, 'ldr', 'r2, [pc, #0x88]')['literal']['value'] == '0x2300ee48'
    check(read, 0x23005824, 'lsls', 'r1, r4, #2')
    check(read, 0x23005826, 'ldr', 'r1, [r1, r2]')
    assert check(read, 0x23005856, 'ldr', 'r2, [pc, #0x60]')['literal']['value'] == '0x2300d304'
    check(read, 0x23005858, 'ldr', 'r1, [r2]')
    check(read, 0x2300585c, 'bl', '#0x23005618')
    check(read, 0x23005864, 'beq', '#0x2300586a')
    check(membership, 0x230058ca, 'lsls', 'r7, r2, #6')
    check(membership, 0x230058cc, 'adds', 'r4, r2, r7')
    check(membership, 0x230058ce, 'lsls', 'r4, r4, #2')
    check(membership, 0x230058d0, 'adds', 'r4, r3, r4')
    check(membership, 0x230058d2, 'lsls', 'r4, r4, #1')
    check(membership, 0x230058d4, 'ldrh', 'r4, [r4, r5]')
    assert check(membership, 0x230058d6, 'ldr', 'r7, [pc, #0x334]')['literal']['value'] == '0x0000ffff'
    check(membership, 0x230058da, 'bne', '#0x230058e0')
    check(membership, 0x230058dc, 'movs', 'r4, #0')
    check(membership, 0x230058ec, 'cmp', 'r4, r6')
    check(membership, 0x230058f0, 'movs', 'r4, #1')
    check(membership, 0x230058fe, 'cmp', 'r3, r4')
    check(membership, 0x23005908, 'cmp', 'r2, #2')
    check(consumer, 0x23009f12, 'bl', '#0x23009a20')
    check(consumer, 0x23009f22, 'bne', '#0x23009f2a')
    check(consumer, 0x23009f36, 'lsls', 'r2, r0')
    check(consumer, 0x23009f3a, 'adds', 'r2, r0, r2')
    prior = out.parent / 'mode5-ipl-map-scratch-source-266-v2.json'
    result = {
        'scope': 'conditional IPL runtime page selector 9a20 and map membership 58bc; no NAND page value or shadow-source proof',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'rea_independent_byte_check': {'evidence_id': 'ev_b117ce52a5d690495e94d3182220dc14c0604d71657d6f9db719f8c634d845fb',
                                       'address': '0x23009a20', 'length': 80,
                                       'sha256': sha(blob[0xda20:0xda20+80]),
                                       'provider': 'Ghidra 12.1.2 raw-binary ARM; byte read only because Thumb decompilation unsupported'},
        'windows': groups,
        'derived_conditional': {
            'map_buffer': '[0x2300d304]=0x2300d480 after a08e init; 5818(0) or 5818(1) reads controller data via 5618 into this pointer',
            'candidate_start': 'u16((u32[0x2300ee4c] >> u8[0x2300f6dd]) + 1)',
            'membership': '58bc returns 1 if candidate equals any examined non-0xffff halfword at map+2*(260*bank+entry), bank=0..1, entry=0..255; sentinel returns 0 early',
            'selected_index': 'first candidate below u16[0x2300eef4] for which 58bc returns 0, else 0xffff',
            'read_index': '9f0a uses selected index and runtime shift 0x2300f6dd to form its controller command/page argument',
        },
        'limits': [
            'The two 5818 attempts may both fail; 5618 hardware outcomes and map bytes are unavailable offline.',
            'Runtime ee4c/f6dd/eef4 and actual selected page number are not established by saved zero-filled RAM.',
            'Membership function scans only until first 0xffff sentinel in this selected buffer; corrupt/unsorted tables can change the result.',
            'No 0x5ffe0000 write, power-cycle persistence, or preference-to-backend5 execution follows.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
