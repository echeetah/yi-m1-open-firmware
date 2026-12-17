#!/usr/bin/env python3
"""Prove the early IPL command-0x20 gates before the 7b28 PIO tail."""

import json
from pathlib import Path
import sys

import capstone

from audit_mode5_ipl_plus4_callback import IPL, EXPECTED, check, offset, sha, window


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    arm, thumb = capstone.CS_MODE_ARM, capstone.CS_MODE_THUMB
    groups = {
        'status1_plus4_callback': window(blob, 0x230042f4, 0x2300431c, arm),
        'controller_init_gate': window(blob, 0x2300a2f2, 0x2300a318, thumb),
        'controller_init_start': window(blob, 0x2300a08e, 0x2300a0bc, thumb),
        'controller_geometry': window(blob, 0x2300a220, 0x2300a2b0, thumb),
        'controller_ready_bit': window(blob, 0x2300a2b0, 0x2300a2f2, thumb),
        'read_entry': window(blob, 0x23007b28, 0x23007ba2, thumb),
        'table_sentinel_exit': window(blob, 0x23007bd4, 0x23007c02, thumb),
        'memfill_start': window(blob, 0x2300bed0, 0x2300bf30, arm),
    }
    cb = groups['status1_plus4_callback']
    gate = groups['controller_init_gate']
    start = groups['controller_init_start']
    geometry = groups['controller_geometry']
    ready = groups['controller_ready_bit']
    entry = groups['read_entry']
    sentinel = groups['table_sentinel_exit']
    fill = groups['memfill_start']
    check(cb, 0x23004300, 'blx', '#0x2300a2f2')
    assert check(gate, 0x2300a2f4, 'ldr', 'r4, [pc, #0xe0]')['literal']['value'] == '0x2300d460'
    check(gate, 0x2300a2f8, 'lsls', 'r0, r0, #0x19')
    check(gate, 0x2300a300, 'bl', '#0x2300a08e')
    check(gate, 0x2300a306, 'lsls', 'r0, r0, #0x19')
    check(gate, 0x2300a308, 'bpl', '#0x2300a312')
    assert check(start, 0x2300a094, 'ldr', 'r5, [pc, #0x2c]')['literal']['value'] == '0x2300d460'
    check(start, 0x2300a09e, 'strb', 'r6, [r5]')
    check(geometry, 0x2300a228, 'cmp', 'r0, #1')
    check(geometry, 0x2300a22a, 'bne', '#0x2300a268')
    assert check(geometry, 0x2300a22e, 'ldr', 'r2, [pc, #0x190]')['literal']['value'] == '0x2300eefe'
    assert check(geometry, 0x2300a232, 'ldr', 'r2, [pc, #0x144]')['literal']['value'] == '0x2300eef4'
    check(geometry, 0x2300a246, 'muls', 'r0, r1, r0')
    assert check(geometry, 0x2300a24a, 'ldr', 'r2, [pc, #0x17c]')['literal']['value'] == '0x2300eefa'
    check(geometry, 0x2300a24e, 'strh', 'r0, [r2]')
    assert check(geometry, 0x2300a26c, 'ldr', 'r1, [pc, #0x108]')['literal']['value'] == '0x2300eef4'
    assert check(geometry, 0x2300a270, 'ldr', 'r1, [pc, #0x154]')['literal']['value'] == '0x2300eefa'
    check(geometry, 0x2300a274, 'strh', 'r0, [r1]')
    assert check(geometry, 0x2300a27a, 'ldr', 'r1, [pc, #0x110]')['literal']['value'] == '0x000003e8'
    check(geometry, 0x2300a27e, 'bls', '#0x2300a286')
    check(geometry, 0x2300a284, 'strh', 'r0, [r1]')
    assert check(geometry, 0x2300a28a, 'ldr', 'r2, [pc, #0x134]')['literal']['value'] == '0x2300eefe'
    check(geometry, 0x2300a290, 'bls', '#0x2300a29a')
    check(geometry, 0x2300a298, 'strh', 'r0, [r1]')
    check(ready, 0x2300a2b0, 'bl', '#0x23009f0a')
    check(ready, 0x2300a2b8, 'cmp', 'r0, #0')
    check(ready, 0x2300a2ba, 'beq', '#0x2300a2be')
    check(ready, 0x2300a2bc, 'b', '#0x2300a2ee')
    check(ready, 0x2300a2e4, 'ldrb', 'r0, [r1]')
    check(ready, 0x2300a2e6, 'movs', 'r2, #0x40')
    check(ready, 0x2300a2e8, 'orrs', 'r0, r2')
    check(ready, 0x2300a2ea, 'strb', 'r0, [r1]')
    assert check(entry, 0x23007b3c, 'ldr', 'r2, [pc, #0x64]')['literal']['value'] == '0x2300d460'
    check(entry, 0x23007b40, 'lsls', 'r0, r0, #0x19')
    check(entry, 0x23007b42, 'bpl', '#0x23007b4c')
    assert check(entry, 0x23007b44, 'ldr', 'r1, [pc, #0x78]')['literal']['value'] == '0x2300ee50'
    check(entry, 0x23007b46, 'ldr', 'r0, [r1]')
    check(entry, 0x23007b4a, 'bne', '#0x23007b5e')
    check(entry, 0x23007b60, 'ldr', 'r0, [r1, #4]')
    check(entry, 0x23007b62, 'lsrs', 'r1, r0, #2')
    assert check(entry, 0x23007b66, 'ldr', 'r2, [pc, #0x5c]')['literal']['value'] == '0x2300f6dd'
    assert check(entry, 0x23007b6c, 'ldr', 'r2, [pc, #0x58]')['literal']['value'] == '0x2300dd0c'
    check(entry, 0x23007b6e, 'lsrs', 'r1, r0')
    check(entry, 0x23007b70, 'strh', 'r1, [r2]')
    assert check(entry, 0x23007b76, 'ldr', 'r2, [pc, #0x38]')['literal']['value'] == '0x2300eefa'
    check(entry, 0x23007b7a, 'cmp', 'r0, r1')
    check(entry, 0x23007b7c, 'blo', '#0x23007b90')
    assert check(entry, 0x23007b96, 'ldr', 'r1, [pc, #0x34]')['literal']['value'] == '0x2300ef00'
    check(entry, 0x23007b9a, 'ldrh', 'r2, [r0, r1]')
    assert check(entry, 0x23007b9c, 'ldr', 'r0, [pc, #0x30]')['literal']['value'] == '0x0000ffff'
    check(sentinel, 0x23007bd4, 'cmp', 'r2, r0')
    check(sentinel, 0x23007bd6, 'bne', '#0x23007bec')
    assert check(sentinel, 0x23007bde, 'ldr', 'r3, [pc, #0x318]')['literal']['value'] == '0x2300ee50'
    assert check(sentinel, 0x23007be0, 'ldr', 'r2, [pc, #0x318]')['literal']['value'] == '0x00000200'
    check(sentinel, 0x23007be2, 'ldr', 'r0, [r3, #8]')
    check(sentinel, 0x23007be4, 'movs', 'r1, #0xff')
    check(sentinel, 0x23007be6, 'blx', '#0x2300bed0')
    check(sentinel, 0x23007bea, 'b', '#0x230081c6')
    check(fill, 0x2300bee4, 'strb', 'r1, [r3], #1')
    check(fill, 0x2300bef0, 'and', 'ip, r1, #0xff')
    check(fill, 0x2300bf18, 'stm', 'r3!, {r5, r6, r7, ip}')
    prior = out.parent/'mode5-ipl-f700-branch-erratum-263-v3.json'
    result = {
        'scope': 'first three software gates to 7b28 read on first status-1 page; not full reachability to PIO tail',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'windows': groups,
        'saved_initial_bytes': {hex(a): blob[offset(a):offset(a)+n].hex() for a, n in [
            (0x2300d460, 1), (0x2300f6dd, 1), (0x2300eefa, 2),
            (0x2300ef00, 2), (0x2300ee50, 12)]},
        'derived_for_first_page_if_9766_state_is_stable': {
            'ee50_word0': 2, 'ee50_word4': 0, 'ee50_word8': '0x2300f700',
            'gate1': 'bit 6 of [0x2300d460] must be set; a08e sets it only after its 9f0a result is 0 and the tail is reached',
            'computed_index_at_0x2300dd0c': '0 >> [0x2300f6dd] = 0 (register shift count; any byte value)',
            'gate2': '[0x2300eefa] must be greater than 0 as unsigned halfword',
            'gate3': 'halfword [0x2300ef00] must differ from 0xffff to avoid 512-byte 0xff fill and early return',
            'init_eefa_if_mode1': '((byte[d460+4]-1)*u16[eefe] + u16(u16[eefe]-u16[eef4])) mod 65536',
            'init_eefa_if_other_mode': 'min(min(u16(u16[eef4]-4),1000),u16[eefe])',
        },
        'limits': [
            'Successful a08e/9f0a and prior status-1 +4 callback timing are not measured on camera.',
            'Later e5b4 state, controller waits, IRQ, 50xx helpers, and PIO tail reachability are not classified here.',
            'Saved BSS zeros are not runtime values after initialization.',
            'No preference shadow, physical persistence, or backend5 conclusion follows.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
