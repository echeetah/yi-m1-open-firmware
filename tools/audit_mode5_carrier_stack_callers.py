#!/usr/bin/env python3
"""Bound the two direct callers of the +0x1cc carrier-store candidate 41b820."""

import json
from pathlib import Path
import struct
import sys

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x41b390: ('push', '{r4, r5, r6, lr}'),
    0x41b394: ('add', 'r4, r0, #0x2c'),
    0x41b3fc: ('str', 'r1, [r4], #-0x2c'),
    0x41b820: ('str', 'r1, [r4, #0x1cc]'),
    0x22d540: ('push', '{r4, lr}'),
    0x22d544: ('sub', 'sp, sp, #0x204'),
    0x22d578: ('mov', 'r0, sp'),
    0x22d57c: ('bl', '#0x41b390'),
    0x22d584: ('add', 'sp, sp, #0x204'),
    0x3d549c: ('push', '{r1, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x3d54a0: ('sub', 'sp, sp, #0x27c'),
    0x3d58e8: ('add', 'r0, sp, #0x78'),
    0x3d58f0: ('bl', '#0x41b390'),
    0x3d58f4: ('add', 'sp, sp, #0x27c'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)

    # The source register is not still input+0x2c at the candidate store:
    # the post-index store at 41b3fc subtracts 0x2c from r4.
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    r4_writes = []
    for address in range(0x41b394, 0x41b824, 4):
        # 41b560..590 is a literal island skipped by 41b55c -> 41b594.
        if 0x41b560 <= address < 0x41b594:
            continue
        ins = next(md.disasm(im.read(address, 4), address), None)
        assert ins is not None, hex(address)
        if capstone.arm.ARM_REG_R4 in ins.regs_access()[1]:
            r4_writes.append(im.disasm(address, address + 4)[0])
    assert [int(r['vma'], 16) for r in r4_writes] == [0x41b394, 0x41b3fc]
    assert im.disasm(0x41b55c, 0x41b560)[0]['operands'] == '#0x41b594'
    assert not [x for x in im.disasm(0x41b390, 0x41b824)
                if x['mnemonic'] in ('bl', 'blx')]

    branches = im.branch_candidates([0x41b390])
    assert [x['vma'] for x in branches['0x0041b390']] == [
        '0x0022d57c', '0x003d58f0']
    # Target offsets are relative to the callers' post-prologue SP. Both
    # 4-byte stores are wholly inside the respective allocated local frames.
    callers = [
        dict(call='0x0022d57c', frame_bytes=0x204, input_offset=0,
             store_offset=0x1cc),
        dict(call='0x003d58f0', frame_bytes=0x27c, input_offset=0x78,
             store_offset=0x78 + 0x1cc),
    ]
    for c in callers:
        assert c['store_offset'] == c['input_offset'] + 0x2c - 0x2c + 0x1cc
        assert c['store_offset'] + 4 <= c['frame_bytes']
        c['within_frame'] = True
        c['store_offset_hex'] = f"0x{c['store_offset']:x}"

    pointer = struct.pack('<I', 0x41b390)
    exact_pointer_word_counts = {name: blob.count(pointer)
                                 for name, blob in im.blobs.items()}
    assert exact_pointer_word_counts == {'text': 0, 'rodata': 0, 'data': 0}
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-multiply-low-bits-230.json'
    assert prior.exists()
    evidence = {
        'scope': '0x41b820 and the two direct aligned A32 callers of 0x41b390; not an indirect-call or complete writer census',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_230_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'r4_writes_from_entry_to_store': r4_writes,
        'direct_branch_candidates': branches,
        'callers': callers,
        'exact_function_pointer_word_counts': exact_pointer_word_counts,
        'derived_target': 'input_r0 + 0x1cc; 0x41b3fc post-indexes r4 by -0x2c',
        'limits': [
            'Only the two direct aligned A32 callers are bounded. Computed/indirect calls and alternate entry into this code remain possible.',
            'Stack-relative classification uses normal frame/nonalias semantics; no runtime stack address was measured.',
            'Absence of a literal pointer word does not rule out computed function pointers.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'direct_callers': len(callers),
                      'offsets': [c['store_offset_hex'] for c in callers]}))


if __name__ == '__main__':
    main()
