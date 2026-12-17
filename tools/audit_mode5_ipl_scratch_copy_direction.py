#!/usr/bin/env python3
"""Verify the direction of an IPL page copy involving controller scratch RAM."""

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
    thumb = window(blob, 0x23008ada, 0x23008af8, capstone.CS_MODE_THUMB)
    arm = window(blob, 0x23000d88, 0x23000e20, capstone.CS_MODE_ARM)
    assert check(thumb, 0x23008ada, 'ldr', 'r0, [pc, #0x1c4]')['literal']['value'] == '0x2300ee50'
    check(thumb, 0x23008adc, 'ldr', 'r1, [r0, #8]')
    check(thumb, 0x23008ae0, 'ldrb', 'r0, [r0, #2]')
    check(thumb, 0x23008ae2, 'movs', 'r2, #1')
    check(thumb, 0x23008ae4, 'lsls', 'r2, r2, #9')
    check(thumb, 0x23008ae6, 'lsls', 'r3, r0, #6')
    check(thumb, 0x23008ae8, 'adds', 'r0, r0, r3')
    assert check(thumb, 0x23008aea, 'ldr', 'r3, [pc, #0x1b8]')['literal']['value'] == '0x2300d304'
    check(thumb, 0x23008aec, 'ldr', 'r3, [r3, #4]')
    check(thumb, 0x23008aee, 'lsls', 'r0, r0, #3')
    check(thumb, 0x23008af0, 'adds', 'r0, r0, r3')
    check(thumb, 0x23008af2, 'blx', '#0x23000d88')
    check(arm, 0x23000d88, 'push', '{r0, lr}')
    check(arm, 0x23000d94, 'ands', 'ip, r0, #3')
    check(arm, 0x23000da4, 'ldrb', 'r3, [r1], #1')
    check(arm, 0x23000da8, 'strb', 'r3, [r0], #1')
    check(arm, 0x23000de0, 'ldm', 'r1!, {r3, r5, ip, lr}')
    check(arm, 0x23000de4, 'stm', 'r0!, {r3, r5, ip, lr}')
    assert u32(blob, 0x2300d308) == 0x2300dd20
    prior = out.parent/'mode5-ipl-f9-scratch-258-v3.json'
    evidence = {
        'scope': 'local IPL copy block only; existence of a control-flow path from f9 to this block and runtime source address remain unproven',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'thumb_copy_callsite': thumb,
        'arm_copy_primitive_prefix': arm,
        'static_derivation': {
            'source': '[0x2300ee50+8]',
            'destination': '[0x2300d304+4] + 0x208*index',
            'saved_destination_base': '0x2300dd20',
            'length': '0x200 bytes',
            'direction': 'r1 -> r0, dynamic command buffer -> IPL scratch',
        },
        'limits': [
            'The local copy block is conditional within its containing helper; the f9 path is not proven to enter it.',
            'The source pointer [0x2300ee50+8], index, controller responses, and DMA writes are runtime state.',
            'No claim that the source or destination aliases the preference shadow, or that a NAND read completes.',
            'No full IPL, BootROM, device, or power-cycle observation.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
