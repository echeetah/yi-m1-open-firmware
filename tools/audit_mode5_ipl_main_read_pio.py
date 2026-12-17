#!/usr/bin/env python3
"""Anchor command-0x20 IPL PIO read into the chosen RAM command buffer."""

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
    thumb = capstone.CS_MODE_THUMB
    groups = {
        'command_dispatch': window(blob, 0x23008b84, 0x23008be2, thumb),
        'read_entry': window(blob, 0x23007b28, 0x23007b40, thumb),
        'range_classifier': window(blob, 0x23004ec0, 0x23004ede, thumb),
        'read_tail': window(blob, 0x230080b0, 0x23008164, thumb),
    }
    dispatch = groups['command_dispatch']
    entry = groups['read_entry']
    classifier = groups['range_classifier']
    tail = groups['read_tail']
    check(dispatch, 0x23008b92, 'cmp', 'r0, #0x20')
    check(dispatch, 0x23008b94, 'beq', '#0x23008bc8')
    check(dispatch, 0x23008bc8, 'bl', '#0x23007b28')
    assert check(entry, 0x23007b2e, 'ldr', 'r5, [pc, #0x8c]')['literal']['value'] == '0x21801002'
    assert check(tail, 0x230080b0, 'ldr', 'r1, [pc, #0x200]')['literal']['value'] == '0x2300ee50'
    check(tail, 0x230080b2, 'ldr', 'r0, [r1, #8]')
    check(tail, 0x230080b4, 'bl', '#0x23004ec0')
    check(tail, 0x230080b8, 'cmp', 'r0, #0')
    check(tail, 0x230080ba, 'beq', '#0x230080ca')
    assert check(classifier, 0x23004ec6, 'lsls', 'r1, r1, #0x1c')['vma'] == '0x23004ec6'
    check(classifier, 0x23004ec8, 'cmp', 'r2, r1')
    check(classifier, 0x23004eca, 'blo', '#0x23004ed4')
    check(classifier, 0x23004ece, 'lsls', 'r1, r1, #0x1e')
    check(classifier, 0x23004ed0, 'cmp', 'r2, r1')
    check(classifier, 0x23004ed2, 'blo', '#0x23004ed8')
    check(classifier, 0x23004ed8, 'movs', 'r1, #0')
    check(tail, 0x230080ca, 'ldr', 'r1, [pc, #0x1e8]')
    check(tail, 0x230080cc, 'ldr', 'r0, [r1, #8]')
    check(tail, 0x230080ce, 'movs', 'r4, #0')
    check(tail, 0x230080d2, 'adds', 'r2, r0, #0')
    check(tail, 0x230080d4, 'ldrh', 'r1, [r5, #0x1a]')
    check(tail, 0x230080d8, 'strh', 'r1, [r2]')
    check(tail, 0x23008152, 'adds', 'r4, #1')
    check(tail, 0x23008158, 'cmp', 'r4, #0x10')
    check(tail, 0x2300815a, 'blo', '#0x230080d2')
    unrolled = [x for x in tail if 0x230080d2 <= int(x['vma'], 16) <= 0x23008150]
    assert len([x for x in unrolled if x['mnemonic'] == 'ldrh' and x['operands'] == 'r1, [r5, #0x1a]']) == 16
    assert len([x for x in unrolled if x['mnemonic'] == 'strh' and x['operands'] == 'r1, [r2]']) == 16
    prior = out.parent/'mode5-ipl-read-source-260-v2.json'
    result = {
        'scope': 'conditional main dispatch of command 0x20 into 512-byte PIO fill of command RAM buffer; no preference-shadow proof',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'prior_evidence_sha256': sha(prior.read_bytes()),
        'windows': groups,
        'derived': {
            'selected_buffer_if_prior_status1_branch_holds': '0x2300f700',
            'range_classifier_return_for_0x2300f700': 0,
            'controller_halfword_register': '0x2180101c',
            'halfword_loads_and_stores_per_iteration': 16,
            'iterations_on_ordinary_loop': 16,
            'bytes_written_on_ordinary_loop': 512,
        },
        'limits': [
            'Reaching 80b0 requires earlier controller/status branches inside 7b28; actual hardware success is not measured.',
            'Other branch through 4ede for buffers outside the classified RAM range is not the selected f700 route.',
            'No link from f700 to 8ada or 0x5ffe0000, no NAND-page identity, no power-cycle persistence, and no backend5 observation follows.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
