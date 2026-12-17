#!/usr/bin/env python3
"""Trace two remaining direct PTP registrar callers to their local command parser."""
import json
from pathlib import Path

from trusted_image import Image


def exact(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
    return row


def main():
    im = Image()
    anchors = [
        exact(im, 0x115d8c, 'push', '{r1, r2, r4, r5, r6, lr}'),
        exact(im, 0x115d9c, 'ldrb', 'r1, [r0]'),
        exact(im, 0x115da0, 'cmp', 'r1, #0x1b'),
        exact(im, 0x115da8, 'bne', '#0x116000'),
        exact(im, 0x115e24, 'add', 'r6, r0, #4'),
        exact(im, 0x115ed0, 'bl', '#0x10afac'),
        exact(im, 0x10afac, 'push', '{r4, r5, r6, lr}'),
        exact(im, 0x10afe4, 'mov', 'pc, r0'),
        exact(im, 0x10b540, 'bl', '#0x107064'),
        exact(im, 0x107164, 'bl', '#0x19ab58'),
        exact(im, 0x116010, 'bl', '#0x10b590'),
        exact(im, 0x10b590, 'push', '{r1, r4, r5, r6, r7, sl, lr}'),
        exact(im, 0x10b5e4, 'mov', 'pc, r0'),
        exact(im, 0x10b9c8, 'bl', '#0x1086b0'),
        exact(im, 0x1087d0, 'bl', '#0x19ab58'),
        exact(im, 0x113250, 'bl', '#0x115d8c'),
        exact(im, 0x1070d4, 'ldr', 'r0, [pc, #0x4c]'),
        exact(im, 0x108704, 'ldr', 'r0, [pc, #0x90]'),
    ]
    assert im.u32(0x107128) == 0x2f5b08
    assert im.u32(0x10879c) == 0x2f5b08
    targets = [0x115d8c, 0x10afac, 0x10b590, 0x107064, 0x1086b0, 0x19ab58]
    callers = im.branch_candidates(targets)
    assert [x['vma'] for x in callers['0x0010afac']] == ['0x00115ed0']
    assert [x['vma'] for x in callers['0x0010b590']] == ['0x00116010']
    assert [x['vma'] for x in callers['0x00115d8c']] == ['0x00113250']
    assert [x['vma'] for x in callers['0x00107064']] == ['0x0010b540']
    assert [x['vma'] for x in callers['0x001086b0']] == ['0x0010b9c8']
    out = Path(__file__).resolve().parents[1] / 'evidence/ptp-registrar-command-entry-178.json'
    obj = {
        'scope': 'direct A32 call edges plus local computed dispatch windows; no proof of switch case reachability or external ingress',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'anchors': anchors,
        'callers': callers,
        'input_magic': im.disasm(0x115d8c, 0x115db0),
        'command_parser': im.disasm(0x115e24, 0x115e6c),
        'dispatch_a': im.disasm(0x10afac, 0x10b01c),
        'dispatch_b': im.disasm(0x10b590, 0x10b600),
        'branch_a': im.disasm(0x10b53c, 0x10b550),
        'branch_b': im.disasm(0x10b9c4, 0x10b9d4),
        'transport_callback_literals': [im.span(0x107128, 4), im.span(0x10879c, 4)],
    }
    out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(anchors),
                      'registrar_direct_callers': len(callers['0x0019ab58'])}))


if __name__ == '__main__':
    main()
