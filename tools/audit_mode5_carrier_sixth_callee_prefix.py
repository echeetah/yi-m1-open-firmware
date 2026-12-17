#!/usr/bin/env python3
"""Read-only bounded audit of the eight copies and division calls in 423098."""

import json
import re
import sys
from pathlib import Path

import capstone

from trusted_image import Image, sha


COPY_SITES = {
    0x4230e4: (0x4230dc, 'add', 'r0, sp, #0xac', 0x4230e0, 0xac, 0x40),
    0x4230f4: (0x4230ec, 'add', 'r0, sp, #0x6c', 0x4230f0, 0x6c, 0x3c),
    0x423114: (0x42310c, 'mov', 'r0, r4', 0x423110, 0x2c, 0x3c),
    0x423138: (0x423130, 'add', 'r0, sp, #0xac', 0x423134, 0xac, 0x40),
    0x423148: (0x423140, 'add', 'r0, sp, #0x6c', 0x423144, 0x6c, 0x40),
    0x42316c: (0x423164, 'add', 'r0, sp, #0xac', 0x423168, 0xac, 0x40),
    0x42317c: (0x423174, 'add', 'r0, sp, #0x6c', 0x423178, 0x6c, 0x40),
    0x42321c: (0x423214, 'add', 'r0, sp, #0xac', 0x423218, 0xac, 0x40),
}


def ins(im, a):
    return im.disasm(a, a + 4)[0]


def calls(im, start, end):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    result = []
    for a in range(start, end, 4):
        obj = next(md.disasm(im.read(a, 4), a), None)
        assert obj is not None, hex(a)
        if obj.id in (capstone.arm.ARM_INS_BL, capstone.arm.ARM_INS_BLX):
            result.append(ins(im, a))
    return result


def written_register(im, start, end, reg):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    out = []
    for a in range(start, end, 4):
        obj = next(md.disasm(im.read(a, 4), a), None)
        assert obj is not None, hex(a)
        if reg in obj.regs_access()[1]:
            out.append(a)
    return out


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = {}

    def anchor(a, m, o):
        row = ins(im, a)
        assert (row['mnemonic'], row['operands']) == (m, o), row
        anchors[f'0x{a:08x}'] = row

    anchor(0x423098, 'push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}')
    anchor(0x42309c, 'sub', 'sp, sp, #0xec')
    anchor(0x4230a0, 'mov', 'sl, r2')
    anchor(0x423eb0, 'add', 'sp, sp, #0xec')
    anchor(0x423eb4, 'pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}')
    assert written_register(im, 0x423098, 0x423eb8,
                            capstone.arm.ARM_REG_SL) == [0x4230a0, 0x423eb4]
    assert written_register(im, 0x423098, 0x423eb8,
                            capstone.arm.ARM_REG_SP) == [
                                0x423098, 0x42309c, 0x423eb0, 0x423eb4]

    body = im.disasm(0x423098, 0x423eb8)
    all_calls = calls(im, 0x423098, 0x423eb8)
    copies = [x for x in all_calls if x['operands'] == '#0x18dbb0']
    divs = [x for x in all_calls if x['operands'] == '#0x18e8f0']
    assert len(all_calls) == 96 and len(copies) == 8 and len(divs) == 88
    assert {int(x['vma'], 16) for x in copies} == set(COPY_SITES)
    copy_ranges = []
    for a, (dst_a, dst_m, dst_o, length_a, off, length) in COPY_SITES.items():
        anchor(a, 'bl', '#0x18dbb0')
        anchor(dst_a, dst_m, dst_o)
        anchor(length_a, 'mov', f'r2, #{hex(length) if length > 9 else length}')
        assert off + length <= 0xec
        copy_ranges.append(dict(call=f'0x{a:08x}',
                                destination=f'local_sp+0x{off:x}',
                                length=length,
                                end_exclusive=f'local_sp+0x{off+length:x}'))
    # Fall-through and all three direct branch predecessors of 42310c
    # establish r4=local_sp+0x2c.
    assert [x['vma'] for x in im.branch_candidates([0x42310c])['0x0042310c']] == [
        '0x00423154', '0x00423188', '0x0042325c']
    for a in (0x423100, 0x42314c, 0x423180, 0x423254):
        anchor(a, 'add', 'r4, sp, #0x2c')
    helper = im.disasm(0x18dbb0, 0x18ddf0)
    helper_stores = [x for x in helper if x['mnemonic'].startswith(('str', 'stm'))]
    assert len(helper_stores) == 19
    assert not calls(im, 0x18dbb0, 0x18ddf0)
    assert all('[r0]' in x['operands'] or
               x['operands'].startswith(('r0!, {', 'sp!, {'))
               for x in helper_stores)
    anchor(0x18dde8, 'pop', '{r0, lr}')
    anchor(0x18ddec, 'bx', 'lr')

    constant_divs = []
    dynamic_divs = []
    for x in divs:
        a = int(x['vma'], 16)
        prev = ins(im, a - 4)
        if (prev['mnemonic'] == 'mov' and prev['operands'] in
                ('r0, #6', 'r0, #0xd', 'r0, #5', 'r0, #0x168')) or (
                prev['mnemonic'] == 'movne' and prev['operands'] == 'r0, #0x168'
                and x['mnemonic'] == 'blne'):
            constant_divs.append(dict(call=x, predecessor=prev))
        else:
            dynamic_divs.append(dict(call=x, predecessor=prev))
    assert len(constant_divs) == 83
    assert [int(x['call']['vma'], 16) for x in dynamic_divs] == [
        0x423880, 0x4238a8, 0x4238d8, 0x4239b8, 0x4239e4]
    # No direct A32 branch enters after the argument setup at a copy or
    # constant-divisor BL. Indirect control transfers remain outside scope.
    direct_entries = im.branch_candidates(list(COPY_SITES) + [
        int(x['call']['vma'], 16) for x in constant_divs])
    assert not any(direct_entries.values())
    div_helper = im.disasm(0x18e8f0, 0x18e9cc)
    assert not any(x['mnemonic'].startswith(('str', 'stm')) for x in div_helper)
    anchor(0x18e904, 'beq', '#0xf6ac')
    anchor(0x18e9c8, 'bx', 'lr')
    # Zero-divisor path is not harmless: it contains two direct global stores
    # and two nested calls. Neither direct destination is c146f728.
    anchor(0xf6ac, 'str', 'lr, [sp, #-4]!')
    anchor(0xf6b0, 'ldr', 'r1, [pc, #0x54]')
    anchor(0xf6c0, 'bl', '#0x367c')
    anchor(0xf6c4, 'ldr', 'r1, [pc, #0x44]')
    anchor(0xf6c8, 'str', 'r0, [r1]')
    anchor(0xf6cc, 'ldr', 'r1, [pc, #0x40]')
    anchor(0xf6d4, 'str', 'r0, [r1]')
    anchor(0xf6e0, 'bl', '#0x1f2c8')
    anchor(0xf6e8, 'pop', '{pc}')
    assert [im.u32(a) for a in (0xf70c, 0xf710, 0xf714)] == [
        0xc09b0624, 0xc09b0608, 0xc14e06ec]

    own_stores = [x for x in body if x['mnemonic'].startswith(('str', 'stm'))]
    assert len(own_stores) == 193
    local_sp = []
    output_sl = []
    dynamic_base = []
    for x in own_stores:
        o = x['operands']
        m = re.search(r'\[sp(?:, #(-?0x[0-9a-f]+|-?[0-9]+))?\]', o)
        n = re.search(r'\[sl(?:, #(-?0x[0-9a-f]+|-?[0-9]+))?\]', o)
        if m:
            off = int(m.group(1), 0) if m.group(1) else 0
            local_sp.append((off, x))
        elif n:
            off = int(n.group(1), 0) if n.group(1) else 0
            output_sl.append((off, x))
        else:
            dynamic_base.append(x)
    assert (len(local_sp), len(output_sl), len(dynamic_base)) == (108, 52, 33)
    assert min(a for a, _ in local_sp) == 3
    assert max(a for a, _ in local_sp) == 0xe8
    assert min(a for a, _ in output_sl) == 0x14
    assert max(a for a, _ in output_sl) == 0x478
    assert 0xe8 + 4 == 0xec
    assert 4 + 0x478 + 4 < 0x6a8

    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-first-five-callees-246-v7.json'
    evidence = dict(
        scope='423098 direct store/callee partition on selected 3d792c call; not full transitive alias proof',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        predecessor_246_v7_sha256=sha(prior.read_bytes()),
        anchors=anchors,
        copy_ranges=copy_ranges,
        copy_helper_store_count=len(helper_stores),
        division_calls_total=len(divs),
        division_constant_nonzero_count=len(constant_divs),
        direct_branches_into_bounded_calls=0,
        dynamic_divisions=dynamic_divs,
        zero_divisor_branch=dict(entry='0x0000f6ac',
                                 direct_global_stores=['0xc09b0608', '0xc14e06ec'],
                                 nested_calls=['0x0000367c', '0x0001f2c8']),
        own_stores=dict(total=len(own_stores),
                        local_sp_count=len(local_sp),
                        output_sl_count=len(output_sl),
                        dynamic_base_count=len(dynamic_base),
                        local_sp_max_offset=0xe8,
                        output_sl_max_offset=0x478),
        limits=[
            'Five division sites still have computed divisors; a zero divisor branches to 0xf6ac, whose effects are not bounded here.',
            'The 33 own stores through intermediate bases need path-consistent index and pointer bounds.',
            'The output sl pointer is preserved in this function body, but transitive preservation on all helper paths has not been proved.',
            'Full 3e669c paths, c146f728 at 3d796c, persistent carrier, and boot mode 5 remain open.',
            'Firmware and camera were not executed.',
        ],
    )
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence':str(out),'copies':len(copies),
                      'constant_divisions':len(constant_divs),
                      'dynamic_divisions':len(dynamic_divs),
                      'variable_base_stores':len(dynamic_base)}))


if __name__ == '__main__': main()
