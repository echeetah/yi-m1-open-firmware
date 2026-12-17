#!/usr/bin/env python3
"""Bound direct memory outputs in the precopy initializer."""

import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0xdbb4: ('bl', '#0x191b78'),
    0xdbb8: ('bl', '#0xf5508'),
    0x191b80: ('ldr', 'r0, [pc, #0x27c]'),
    0x191b84: ('bl', '#0xc1854'),
    0x191b88: ('ldr', 'r0, [pc, #0x278]'),
    0x191b8c: ('mov', 'r1, #0x80'),
    0x191b90: ('bl', '#0x18df70'),
    0x191b94: ('mov', 'r2, #0x10'),
    0x191b98: ('ldr', 'r1, [pc, #0x26c]'),
    0x191b9c: ('bl', '#0x85e30'),
    0x191ba0: ('mov', 'r2, #0x10'),
    0x191ba4: ('ldr', 'r1, [pc, #0x264]'),
    0x191ba8: ('bl', '#0x163544'),
    0x191bac: ('mov', 'r1, sp'),
    0x191bb0: ('mov', 'r0, #5'),
    0x191bb4: ('bl', '#0x557c'),
    0x191bc4: ('add', 'r0, sp, #0x10'),
    0x191bc8: ('stm', 'r0, {r1, r2, r3}'),
    0x191bcc: ('bl', '#0xfa60'),
    0x191bd0: ('strh', 'r0, [sp, #0x1c]'),
    0x191bd4: ('mov', 'r0, #5'),
    0x191bd8: ('bl', '#0x55b0'),
    0x191be8: ('str', 'r4, [r0]'),
    0x191bf0: ('bl', '#0x18e814'),
    0x191bf8: ('str', 'r0, [r1]'),
    0x191c04: ('bl', '#0x18e814'),
    0x191c0c: ('str', 'r0, [r4]'),
    0x191c10: ('b', '#0x1dddc'),
    0x1dddc: ('add', 'sp, sp, #0x20'),
    0x1dde0: ('pop', '{r4, pc}'),
    0xc1854: ('mov', 'r4, lr'),
    0xc1858: ('mov', 'r1, #0x40'),
    0xc185c: ('bl', '#0x18df70'),
    0xc1860: ('mov', 'pc, r4'),
    0x85e30: ('mov', 'r4, lr'),
    0x85e34: ('add', 'r0, sp, #0x10'),
    0x85e38: ('bl', '#0x18dbb0'),
    0x85e3c: ('mov', 'pc, r4'),
    0x163544: ('mov', 'r4, lr'),
    0x163548: ('mov', 'r0, sp'),
    0x16354c: ('bl', '#0x18dbb0'),
    0x163550: ('mov', 'pc, r4'),
    0x557c: ('cmp', 'r0, #8'),
    0x5594: ('stmne', 'r1, {r2, r3, ip}'),
    0x559c: ('strbne', 'r0, [r1, #0xc]'),
    0x55a0: ('strbne', 'r0, [r1, #0xd]'),
    0xfa60: ('mov', 'r1, r0'),
    0xfa64: ('mov', 'r0, #0'),
    0xfa68: ('mov', 'pc, lr'),
    0x18df70: ('subs', 'r1, r1, #0xc'),
    0x18dfd0: ('stm', 'r0!, {r2, r3, ip}'),
    0x18dff0: ('str', 'r2, [r0], #4'),
    0x18dffc: ('bx', 'lr'),
    0x18dbb0: ('push', '{r0, lr}'),
    0x18dde8: ('pop', '{r0, lr}'),
    0x18ddec: ('bx', 'lr'),
    0x55b0: ('push', '{r4, r5, r6, r7, lr}'),
    0x55b4: ('ldr', 'r4, [pc, #0x240]'),
    0x5618: ('ldr', 'r3, [r4, #0x34]'),
    0x5650: ('str', 'r1, [r3, r5, lsl #4]'),
    0x5660: ('add', 'r2, r4, #0x14'),
    0x5664: ('str', 'r0, [r2, r5, lsl #2]'),
    0x567c: ('str', 'r0, [r4]'),
    0x5684: ('bl', '#0x5770'),
    0x5690: ('ldr', 'r1, [r4, #0x34]'),
    0x569c: ('str', 'r1, [r0, #8]'),
    0x5774: ('ldr', 'r4, [pc, #0x84]'),
    0x5778: ('bl', '#0xfa84'),
    0x5794: ('ldr', 'r1, [r4]'),
    0x57a0: ('str', 'r2, [r1, #4]'),
    0xfa8c: ('bl', '#0x14dea4'),
    0x14dea4: ('ldr', 'r0, [r4]'),
}


def stores(rows):
    return [r for r in rows if r['mnemonic'].startswith(('str', 'stm'))]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row)
        anchors.append(row)
    assert im.u32(0x191e04) == 0xc144eeec
    assert im.u32(0x191e08) == 0xc144efec
    assert im.u32(0x191e0c) == 0x008353d4
    assert im.u32(0x191e10) == 0x008353e4
    assert im.u32(0x57fc) == 0xc14de438
    assert im.u32(0x5800) == 0xc14de43c
    assert [im.u32(a) for a in (0x191dfc, 0x191df8, 0x191df4)] == [
        0xc09cf064, 0xc09cf068, 0xc09cf06c]

    prefix = im.disasm(0x191b78, 0x191bdc)
    prefix_calls = [r for r in prefix if r['mnemonic'] in ('bl', 'blx')]
    prefix_stores = stores(prefix)
    assert [r['vma'] for r in prefix_calls] == [
        f'0x{a:08x}' for a in
        (0x191b84, 0x191b90, 0x191b9c, 0x191ba8,
         0x191bb4, 0x191bcc, 0x191bd8)]
    assert [r['vma'] for r in prefix_stores] == [
        '0x00191bc8', '0x00191bd0']
    post = im.disasm(0x191bdc, 0x191c14)
    post_stores = stores(post)
    assert [r['vma'] for r in post_stores] == [
        '0x00191be8', '0x00191bf8', '0x00191c0c']
    zero = im.disasm(0x18df70, 0x18e000)
    copier = im.disasm(0x18dbb0, 0x18ddf0)
    zero_stores = stores(zero)
    copy_stores = stores(copier)
    assert zero_stores and copy_stores
    assert all(any(s in r['operands'] for s in ('[r0', 'r0!', 'sp!'))
               for r in zero_stores)
    assert all(any(s in r['operands'] for s in ('[r0', 'r0!', 'sp!'))
               for r in copy_stores)
    assert not [r for r in copier if r['mnemonic'] in ('bl', 'blx')]
    assert not stores(im.disasm(0xfa60, 0xfa6c))
    assert not stores(im.disasm(0x18e814, 0x18e8dc))
    assert 0xc144eeec + 4 * 0x40 == 0xc144efec
    assert 0xc144efec + 4 * 0x80 == 0xc144f1ec
    assert not (0xc144eeec <= 0x5ffe01cc < 0xc144f1ec)

    between = im.disasm(0x5618, 0x5694)
    between_stores = stores(between)
    assert [r['vma'] for r in between_stores] == [
        '0x00005650', '0x00005664', '0x0000567c']
    assert [r['vma'] for r in between if r['mnemonic'] in ('bl', 'blx')] == [
        '0x00005644', '0x00005654', '0x00005668',
        '0x00005684', '0x0000568c']
    assert [r['vma'] for r in stores(im.disasm(0x5770, 0x57b0))] == [
        '0x000057a0']
    for a, b in ((0x5384, 0x5394), (0x5394, 0x53ac),
                 (0x583c, 0x5844), (0x5848, 0x5854),
                 (0x5860, 0x586c), (0x14dea4, 0x14deb0)):
        assert not stores(im.disasm(a, b))
    assert 0x5ffe0174 + 5 * 16 == 0x5ffe01c4
    assert 0xc14de438 + 0x14 + 5 * 4 == 0xc14de460
    assert 0x22810080 + 4 == 0x22810084
    assert len({0x5ffe01c4, 0xc14de460, 0xc14de438,
                0x22810084} & {0xc14de46c}) == 0

    evidence = {
        'scope': 'selected direct synchronous effects in 191b78; two fixed zeroing calls, two 16-byte stack copies, stack packet builder, three global stores; conditional nested check between 55b0 B reads; excludes other 55b0 effects and async writes',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'prefix_calls': prefix_calls,
        'prefix_direct_stores': prefix_stores,
        'post_55b0_direct_stores': post_stores,
        'zero_helper_stores': zero_stores,
        'copy_helper_stores': copy_stores,
        'between_B_reads_stores': between_stores,
        'between_B_reads_nested': {
            '5770': im.disasm(0x5770, 0x57b0),
            'fa84': im.disasm(0xfa84, 0xfa94),
            '14dea4': im.disasm(0x14dea4, 0x14deb0),
            '5384_5394': im.disasm(0x5384, 0x53ac),
            '583c_586c': im.disasm(0x583c, 0x586c),
        },
        'selected_output_ranges': {
            'c1854_zero': '[0xc144eeec,0xc144efec) (0x40 words)',
            '18df70_zero': '[0xc144efec,0xc144f1ec) (0x80 words)',
            '85e30_copy': '[caller_sp+0x10,caller_sp+0x20) (0x10 bytes)',
            '163544_copy': '[caller_sp,caller_sp+0x10) (0x10 bytes)',
            '557c_packet': '[caller_sp,caller_sp+0x0e)',
            'fa60': 'no store; returns r1=packet pointer and r0=0',
            'post_55b0': 'three direct global words c09cf064/68/6c; arithmetic-only 18e814',
        },
        'remaining_direct_shadow_alias': '55b0 late [B+0x58], B=[c14de46c]; requires B=0x5ffe0174 for 0x5ffe01cc',
        'conditional_B_stability': 'for r5=5, B=0x5ffe0174, head=[c14de43c]=0x22810080, ordinary stack and no IRQ, own/nested stores between 5618 and 5690 miss c14de46c',
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
