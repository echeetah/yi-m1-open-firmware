#!/usr/bin/env python3
"""Trace direct index origins of 41daec without assuming callee preservation."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x309f7c: ('mov', 'r1, sp'),
    0x309f80: ('mov', 'r0, #0'),
    0x1a378: ('mov', 'r1, sp'),
    0x1a37c: ('mov', 'r0, #1'),
    0x3d6150: ('bl', '#0x309f7c'),
    0x3d6154: ('bl', '#0x418db0'),
    0x3d616c: ('bl', '#0x1a378'),
    0x3d6170: ('bl', '#0x418db0'),
    0x418db0: ('b', '#0x22c8ec'),
    0x22c8f4: ('mov', 'r6, r0'),
    0x22cd60: ('mov', 'r0, r6'),
    0x22cd64: ('bl', '#0x22e69c'),
    0x22e6a8: ('mov', 'r4, r0'),
    0x22e6d4: ('mov', 'r1, r4'),
    0x22e6dc: ('bl', '#0x41daec'),
    0x3dd268: ('mov', 'r2, r1'),
    0x3dd270: ('ldrb', 'r0, [r4, #0x148]'),
    0x3d7800: ('push', '{r4, r5, r6, r7, lr}'),
    0x3d7810: ('bl', '#0x3ffe50'),
    0x3ffe50: ('mov', 'r4, r1'),
    0x3d78ac: ('bl', '#0x3dd268'),
    0x3d78b0: ('bl', '#0x4192f0'),
    0x419300: ('mov', 'r4, r0'),
    0x419324: ('mov', 'r1, r4'),
    0x41932c: ('bl', '#0x41daec'),
    0x3d5d40: ('ldrb', 'r1, [r4, #0x148]'),
    0x3d796c: ('bl', '#0x3d5d40'),
    0x3d7970: ('bl', '#0x41daec'),
}


def writes_register(im, start, end, reg):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    out = []
    for a in range(start, end, 4):
        ins = next(md.disasm(im.read(a, 4), a), None)
        assert ins is not None, hex(a)
        if reg in ins.regs_access()[1]:
            out.append(im.disasm(a, a+4)[0])
    return out


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    branches = im.branch_candidates([0x418db0, 0x22c8ec, 0x22e69c,
                                     0x4192f0, 0x3d7800])
    assert [x['vma'] for x in branches['0x00418db0']] == ['0x003d6154', '0x003d6170']
    assert [x['vma'] for x in branches['0x0022c8ec']] == ['0x00418db0']
    assert [x['vma'] for x in branches['0x0022e69c']] == ['0x0022cd64']
    assert [x['vma'] for x in branches['0x004192f0']] == ['0x003d78b0']
    assert [x['vma'] for x in branches['0x003d7800']] == [
        '0x00355f44', '0x003d7cf8', '0x003d8158']
    r6_writes = writes_register(im, 0x22c8ec, 0x22cd64, capstone.arm.ARM_REG_R6)
    assert [x['vma'] for x in r6_writes] == ['0x0022c8f4']
    calls_to_wrapper = [x for x in im.disasm(0x22c8ec, 0x22cd68)
                        if x['mnemonic'].startswith('bl')]
    assert len(calls_to_wrapper) == 84 and calls_to_wrapper[-1]['vma'] == '0x0022cd64'
    r4_writes_wrapper = writes_register(im, 0x22e69c, 0x22e6dc, capstone.arm.ARM_REG_R4)
    assert [x['vma'] for x in r4_writes_wrapper] == ['0x0022e6a0', '0x0022e6a8']
    r4_writes_nested = writes_register(im, 0x4192f0, 0x41932c, capstone.arm.ARM_REG_R4)
    assert [x['vma'] for x in r4_writes_nested] == ['0x00419300']
    r4_writes_parent = writes_register(im, 0x3d7800, 0x3d7970, capstone.arm.ARM_REG_R4)
    assert not r4_writes_parent
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-indexed-mmio-241-v1.json'
    evidence = {
        'scope': 'Direct index origins for three 41daec callers; no transitive callee-preservation proof',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_241_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'direct_branch_candidates': branches,
        'r6_writes_in_22c8ec_before_22cd64': r6_writes,
        'direct_calls_in_22c8ec_including_final_wrapper': len(calls_to_wrapper),
        'intervening_direct_calls_before_wrapper': len(calls_to_wrapper)-1,
        'r4_writes_in_22e69c_before_41daec': r4_writes_wrapper,
        'r4_writes_in_4192f0_before_41daec': r4_writes_nested,
        'r4_writes_in_3d7800_body_before_41daec': r4_writes_parent,
        'bounded_origins': {
            '22e6dc': 'two direct inputs to 22c8ec provide r0=0/1; r6 holds r0 locally, subject to 83 intervening direct BL and nested effects before the final wrapper call',
            '41932c': '3d7800 helper 3ffe50 sets r4=input_r1; 3dd268 loads r0=byte [r4+0x148]; 4192f0 carries it in r4 across 41d3e4, preservation not proved here',
            '3d7970': '3d7800 helper 3ffe50 sets r4=input_r1; 3d5d40 immediately loads r1=byte [r4+0x148] and r0=sp+4; no intervening call',
        },
        'limits': [
            'The 83 intervening direct calls, their nested effects, and possible asynchronous mutation have not been proved to preserve r6.',
            'The source byte [input_r1+0x148] in the 3d7800 routes is unsigned 0..255; its producer and runtime range have not been established. Intervening callees may modify r4.',
            'Only direct aligned A32 branches are enumerated; computed/indirect entries remain.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'intervening_calls': len(calls_to_wrapper)-1}))


if __name__ == '__main__':
    main()
