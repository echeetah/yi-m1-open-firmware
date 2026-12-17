#!/usr/bin/env python3
"""Check the local count/divisor invariant of 4238a0..4238fc, read-only."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x42388c: ('bl', '#0x18e8f0'),
    0x423890: ('str', 'r0, [sp, #0x20]'),
    0x423894: ('mov', 'r7, #0'),
    0x423898: ('str', 'r7, [sp, #0xc]'),
    0x42389c: ('b', '#0x4238f0'),
    0x4238a0: ('mov', 'r6, r1'),
    0x4238a4: ('mul', 'r1, r6, r4'),
    0x4238a8: ('bl', '#0x18e8f0'),
    0x4238b8: ('add', 'r3, sp, #0x6c'),
    0x4238c0: ('add', 'r0, sp, #0xac'),
    0x4238c4: ('str', 'r2, [r0, r7, lsl #2]'),
    0x4238c8: ('add', 'r0, sp, #0x2c'),
    0x4238d0: ('ldr', 'r0, [sp, #0x20]'),
    0x4238d4: ('str', 'ip, [r3, r7, lsl #2]'),
    0x4238d8: ('bl', '#0x18e8f0'),
    0x4238e0: ('str', 'r0, [r1, r7, lsl #2]'),
    0x4238e4: ('add', 'r7, r7, #1'),
    0x4238e8: ('add', 'r6, r6, #1'),
    0x4238ec: ('str', 'r6, [sp, #0xc]'),
    0x4238f0: ('ldr', 'r1, [sp, #0xc]'),
    0x4238f4: ('ldr', 'r0, [sp, #0x20]'),
    0x4238f8: ('cmp', 'r1, r0'),
    0x4238fc: ('blt', '#0x4238a0'),
}


def written(im, start, end, register):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    ans = []
    for a in range(start, end, 4):
        z = next(md.disasm(im.read(a, 4), a), None)
        assert z is not None, hex(a)
        if register in z.regs_access()[1]: ans.append(a)
    return ans


def main():
    out = Path(sys.argv[1])
    if out.exists(): raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    incoming = im.branch_candidates([0x4238f0,0x4238a0,
                                     0x4238a8,0x4238d0,0x4238d8])
    assert [x['vma'] for x in incoming['0x004238f0']] == ['0x0042389c']
    assert [x['vma'] for x in incoming['0x004238a0']] == ['0x004238fc']
    assert not incoming['0x004238a8']
    assert not incoming['0x004238d0']
    assert not incoming['0x004238d8']
    # Between the signed guard's load and first BL, r0 stays the loaded bound.
    assert written(im,0x4238f8,0x423900,capstone.arm.ARM_REG_R0)==[]
    assert written(im,0x4238a0,0x4238a8,capstone.arm.ARM_REG_R0)==[]
    # Between second load and BL, the indexed store does not rewrite r0.
    assert written(im,0x4238d4,0x4238d8,capstone.arm.ARM_REG_R0)==[]
    # The loop index only increments in this body; it starts at zero.
    assert written(im,0x4238a0,0x4238f0,capstone.arm.ARM_REG_R7)==[0x4238e4]
    body=im.disasm(0x423098,0x423eb8)
    assert [x['vma'] for x in body if x['mnemonic'].startswith(('str','stm'))
            and '[sp, #0x20]' in x['operands']] == ['0x00423890']
    assert [x['vma'] for x in body if x['mnemonic'].startswith(('str','stm'))
            and '[sp, #0xc]' in x['operands']] == [
                '0x00423898','0x004238ec','0x004239f4']
    # If N=[sp+20] is positive on first guard, iteration i=0..N-1 has
    # count i and r7=i. If N<=0, no iteration; in either case both BLs
    # inside reached iterations get N>0 under non-aliased local memory.
    prior=Path(__file__).resolve().parents[1]/'evidence/mode5-carrier-sixth-callee-prefix-247-v4.json'
    evidence=dict(
        scope='local loop at 4238a0..4238fc, ordinary non-aliased stack; no absolute N bound',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        predecessor_247_v4_sha256=sha(prior.read_bytes()),
        anchors=anchors,
        incoming_direct_branches={k:[x['vma'] for x in v] for k,v in incoming.items()},
        invariant='N=[sp+0x20]. If N>0, reached iteration i has [sp+0xc]=r7=i, 0<=i<N; if N<=0 loop is skipped. Divisors at 4238a8 and 4238d8 are N.',
        dynamic_division_sites_guarded=['0x004238a8','0x004238d8'],
        dynamic_division_sites_still_open=['0x00423880','0x004239b8','0x004239e4'],
        limits=[
            'N itself is not absolutely bounded by this loop; indexed stores can exceed the 0xec local frame for sufficiently large N.',
            'Proof assumes no asynchronous or out-of-bounds alias overwrites local slots sp+0xc/sp+0x20 during the loop.',
            'Indirect branches into the middle of this loop are not excluded by the direct A32 xref scan.',
            'The earlier divisor at 423880 and later two divisors remain unresolved; full 423098 effects are open.',
            'The camera and firmware were not executed.',
        ],
    )
    out.write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'guarded_divisions':2,
                      'unresolved_divisions':3,'absolute_N_bound':None}))


if __name__=='__main__':main()
