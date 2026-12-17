#!/usr/bin/env python3
"""Bound five direct callees on the selected 3d78f0 branch; never run firmware."""

import json
import re
import sys
from pathlib import Path

import capstone

from trusted_image import Image, sha


ANCHORS = {
    0x3d7804: ('ldr', 'r7, [pc, #0x738]'),
    0x3d78f4: ('add', 'r2, sp, #4'),
    0x3d78f8: ('bl', '#0x41d3e4'),
    0x3d7908: ('add', 'r1, r1, sp'),
    0x3d790c: ('bl', '#0x22ef90'),
    0x3d7910: ('add', 'r2, sp, #4'),
    0x3d791c: ('bl', '#0x22f3e8'),
    0x3d792c: ('bl', '#0x423098'),
    0x3d7940: ('bl', '#0x41e00c'),
    0x3d7954: ('bl', '#0x424104'),
    0x41d3e4: ('push', '{r4, r5, r6, lr}'),
    0x41d3e8: ('sub', 'sp, sp, #0x240'),
    0x41d3f8: ('strne', 'ip, [r2, #8]'),
    0x41d400: ('lsl', 'r3, r0, #2'),
    0x41d40c: ('add', 'r4, sp, #0x1e0'),
    0x41d420: ('add', 'r6, sp, #0x180'),
    0x41d430: ('add', 'r5, sp, #0x120'),
    0x41d43c: ('add', 'r5, sp, #0xc0'),
    0x41d448: ('add', 'r5, sp, #0x60'),
    0x41d460: ('cmp', 'r0, #0x18'),
    0x41d46c: ('add', 'r2, r2, #8'),
    0x41d47c: ('add', 'r2, r2, #0x194'),
    0x41d7c8: ('b', '#0x41d824'),
    0x41d97c: ('add', 'sp, sp, #0x240'),
    0x41d980: ('pop', '{r4, r5, r6, pc}'),
    0x22ef94: ('add', 'r5, r2, #0x1ac'),
    0x22efa4: ('add', 'r5, r5, #0x154'),
    0x22efc8: ('add', 'r0, r5, #0x1c'),
    0x22efcc: ('mov', 'r1, #0x30'),
    0x22efd0: ('bl', '#0x18e000'),
    0x22efe0: ('add', 'r5, r5, #0x5c'),
    0x22f018: ('pop', '{r4, r5, pc}'),
    0x18e000: ('mov', 'r2, r1'),
    0x18e004: ('mov', 'r1, #0'),
    0x18e008: ('b', '#0x18dafc'),
    0x18db2c: ('blo', '#0x18db84'),
    0x18db84: ('subs', 'r2, r2, #4'),
    0x18db88: ('strhs', 'ip, [r3], #4'),
    0x18db90: ('strhs', 'ip, [r3], #4'),
    0x18db9c: ('bxeq', 'lr'),
    0x22f3e8: ('mov', 'r0, #0'),
    0x22f438: ('bx', 'lr'),
    0x41e00c: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x41e67c: ('stmib', 'r3, {r8, sb, ip}'),
    0x41e688: ('stm', 'r8, {r3, r4, r5, r6, r7, sl, fp, lr}'),
    0x41e724: ('pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
    0x424104: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x424834: ('pop', '{r4, r5, r6, r7, r8, sb, sl, fp, pc}'),
}


def stores(rows):
    return [x for x in rows if x['mnemonic'].startswith(('str', 'stm'))]


def calls(rows):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    return [x for x in rows
            if (ins := next(md.disasm(bytes.fromhex(x['bytes_hex']),
                                      int(x['vma'], 16)), None)) is not None
            and ins.id in (capstone.arm.ARM_INS_BL, capstone.arm.ARM_INS_BLX)]


def register_writers(im, start, end, register, skipped=()):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    found = []
    for a in range(start, end, 4):
        if any(lo <= a < hi for lo, hi in skipped):
            continue
        ins = next(md.disasm(im.read(a, 4), a), None)
        assert ins is not None, hex(a)
        if register in ins.regs_access()[1]:
            found.append(a)
    return found


def r2_ranges(rows):
    offsets = []
    for x in stores(rows):
        m = re.search(r'\[r2(?:, #(-?0x[0-9a-f]+|-?[0-9]+))?\]', x['operands'])
        if m:
            off = int(m.group(1), 0) if m.group(1) else 0
            offsets.append((off, off + 4))
        elif x['operands'].startswith('r2, {'):
            count = x['operands'].split('{', 1)[1].count(',') + 1
            offsets.append((0, count * 4))
        else:
            assert '[sp' in x['operands'] or x['operands'].startswith('sp, {') or x['vma'] in (
                '0x0041e67c', '0x0041e688'), x
    return min(a for a, _ in offsets), max(b for _, b in offsets)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for a, expected in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.u32(0x3d7f44) == 0x6a8

    first = im.disasm(0x41d3e4, 0x41d984)
    # An unconditional branch skips this embedded literal island.
    first_code = [x for x in first if not 0x41d7cc <= int(x['vma'], 16) < 0x41d824]
    assert not calls(first_code)
    assert len(stores(first_code)) == 156
    assert all(any(token in x['operands'] for token in
                   ('[r2', '[r4', '[r5', '[r6', '[sp', 'r2, {'))
               for x in stores(first_code))
    # Loop is 0..23, so indexed local stores do not escape the 0x240 frame.
    assert (0x1e0 + 23 * 4 + 4) == 0x240
    r2_shift = 0
    output1 = []
    for x in first_code:
        a = int(x['vma'], 16)
        if a == 0x41d46c: r2_shift += 8
        if a == 0x41d47c: r2_shift += 0x194
        if x in stores(first_code):
            m = re.search(r'\[r2(?:, #(-?0x[0-9a-f]+|-?[0-9]+))?\]', x['operands'])
            if m:
                off = int(m.group(1), 0) if m.group(1) else 0
                output1.append((r2_shift + off, r2_shift + off + 4))
            elif x['operands'].startswith('r2, {'):
                n = x['operands'].split('{', 1)[1].count(',') + 1
                output1.append((r2_shift, r2_shift + n * 4))
    assert min(a for a, _ in output1) == 8
    assert max(b for _, b in output1) == 0x35c
    assert register_writers(im, 0x41d3e4, 0x41d984,
                            capstone.arm.ARM_REG_R2,
                            ((0x41d7cc, 0x41d824),)) == [0x41d46c, 0x41d47c]

    second = im.disasm(0x22ef90, 0x22f01c)
    assert [x['vma'] for x in calls(second)] == ['0x0022efd0']
    assert len(stores(second)) == 9
    assert all(x['operands'].startswith(('r5, {', 'r5!, {')) or '[r5,' in x['operands']
               for x in stores(second))
    # r5 = parent_sp+4+0x1ac, then +0x154 and +0x5c. Two STM! advance it.
    # The last STR reaches offset 0x3a0 (exclusive 0x3a4) from input r2.
    assert 0x1ac + 0x154 == 0x300
    assert 0x300 + 0x5c + 5*4 + 6*4 + 0x18 + 4 == 0x3a4
    assert register_writers(im, 0x22ef90, 0x22f018,
                            capstone.arm.ARM_REG_R5) == [
                                0x22ef94, 0x22efa4, 0x22efe0,
                                0x22eff8, 0x22f008]
    memset = im.disasm(0x18dafc, 0x18dbb0)
    assert not calls(memset)
    # r0 = input_r2+0x31c, length=0x30: aligned, short (<0x40) path.
    assert 0x300 + 0x1c == 0x31c
    assert 0x30 < 0x40
    assert len(stores(memset)) == 11

    third = im.disasm(0x22f3e8, 0x22f43c)
    assert not calls(third)
    assert len(stores(third)) == 16
    assert all('[r2,' in x['operands'] for x in stores(third))
    assert r2_ranges(third) == (0x18, 0x4ac)
    assert not register_writers(im, 0x22f3e8, 0x22f43c,
                                capstone.arm.ARM_REG_R2)

    fifth = im.disasm(0x41e00c, 0x41e728)
    sixth = im.disasm(0x424104, 0x424838)
    summaries = []
    for name, start, end, rows, count, expected_range in (
        ('41e00c', 0x41e00c, 0x41e728, fifth, 75, (0x278, 0x300)),
        ('424104', 0x424104, 0x424838, sixth, 84, (0x4ac, 0x534)),
    ):
        assert not calls(rows)
        assert len(stores(rows)) == count
        assert r2_ranges(rows) == expected_range
        r2_writes = register_writers(im, start, end,
                                     capstone.arm.ARM_REG_R2)
        assert not r2_writes
        summaries.append(dict(function=name, store_count=count,
                              input_r2_offset_range_exclusive=expected_range,
                              r2_writes=r2_writes))
    assert im.disasm(0x41e678, 0x41e67c)[0]['operands'] == 'r3, r2, #0x284'
    assert im.disasm(0x41e684, 0x41e688)[0]['operands'] == 'r8, r2, #0x294'
    assert 4 + max(0x35c, 0x3a4, 0x4ac, 0x300, 0x534) < 0x6a8

    fourth = im.disasm(0x423098, 0x423eb8)
    fourth_calls = calls(fourth)
    assert len(fourth_calls) == 96
    assert set(x['operands'] for x in fourth_calls) == {
        '#0x18dbb0', '#0x18e8f0'}
    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-second-branch-cutset-245-v1.json'
    evidence = dict(
        scope='Selected 355f44 -> 3d78f0 branch; five direct callees only, normal nonaliased stack',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        predecessor_245_sha256=sha(predecessor.read_bytes()),
        anchors=anchors,
        parent_frame_bytes=0x6a8,
        first_41d3e4=dict(store_count=len(stores(first_code)), nested_calls=0,
                            input_r2_offset_range_exclusive=(8,0x35c),
                            literal_island_excluded='41d7cc..41d820; b at 41d7c8 targets 41d824'),
        second_22ef90=dict(store_count=len(stores(second)),
                            nested_call='18e000 -> 18dafc (aligned 0x30-byte zero fill)',
                            input_r2_upper_exclusive=0x3a4),
        third_22f3e8=dict(store_count=len(stores(third)),
                             input_r2_offset_range_exclusive=(0x18,0x4ac)),
        later_stack_callees=summaries,
        unresolved_423098=dict(call_count=len(fourth_calls),
                               distinct_targets=sorted(set(x['operands'] for x in fourth_calls))),
        limits=[
            'The 423098 callee and its 99 direct BL instructions have not been bounded transitively.',
            'The full 3e669c object-sensitive path has not been bounded.',
            'This is a normal nonalias stack proof for five named callees, not an exhaustive dynamic/IRQ writer census.',
            'No camera state, persistent carrier, or boot-to-backend-5 route was established.',
            'No firmware code was executed.',
        ],
    )
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'stack_bounded_callees':5,
                      'unresolved_direct_callee':'0x423098',
                      'remaining_object_helper':'0x3e669c'}))


if __name__ == '__main__': main()
