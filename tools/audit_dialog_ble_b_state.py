#!/usr/bin/env python3
"""Read-only, bounded evidence for the B word in the ...a0 BLE branch."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


B = 0xc1514a14
CONDITIONAL_ONE = (0x136fbc, 0x13b824, 0x13b878, 0x16e870,
                   0x170b24, 0x173424, 0x173478)
DIRECT_ZERO = (0x137034, 0x13b8a4, 0x1673d4, 0x16e8e0,
               0x170bec, 0x170c08, 0x1734a4)
ANCHORS = {
    0x14b850: ('ldr', 'r1, [pc, #0x91c]'),
    0x14b854: ('b', '#0x58f8'),
    0x58f8: ('str', 'r0, [r1]'),
    0x14b858: ('ldr', 'r1, [pc, #0x914]'),
    0x14b85c: ('b', '#0xf10c'),
    0x14b864: ('ldr', 'r2, [pc, #0x908]'),
    0x14b868: ('bl', '#0x35057c'),
    0x35057c: ('mov', 'r1, #0'),
    0x350580: ('str', 'r1, [r2]'),
    0x3ff6bc: ('mov', 'r0, #0'),
    0x169960: ('mov', 'r0, #0'),
    0x172594: ('mov', 'r0, #0'),
    0xf6764: ('cmp', 'r0, #1'),
    0xf6768: ('moveq', 'r0, #1'),
    0xf676c: ('mov', 'pc, lr'),
    0x14bab4: ('ldr', 'ip, [pc, #0x6b8]'),
    0x14bad4: ('bl', '#0x1863e8'),
    0x14bad8: ('popeq', '{r0, r1, r2, r3, r4, pc}'),
    0x14badc: ('mov', 'r0, #1'),
    0x14bae0: ('str', 'r0, [ip]'),
    0x1863e8: ('ldr', 'r0, [ip]'),
    0x1863ec: ('cmp', 'r0, #1'),
    0x14b948: ('ldr', 'r1, [pc, #0x830]'),
    0x14b954: ('stm', 'sp, {r1, r2}'),
    0x14b9ac: ('bl', '#0x57558'),
    0x14b9c4: ('bne', '#0x14ba38'),
    0x14ba38: ('ldr', 'r1, [pc, #0x734]'),
    0x14ba3c: ('b', '#0x22480'),
    0x22480: ('mov', 'r0, #0'),
    0x22484: ('str', 'r0, [r1]'),
    0x14bdcc: ('ldreq', 'r1, [pc, #0x3a0]'),
    0x14bdd0: ('streq', 'r0, [r1]'),
    0x12f200: ('subs', 'r1, r1, #0x1a00'),
    0x12f204: ('subsne', 'r1, r1, #0x400'),
    0x12f208: ('beq', '#0x12f22c'),
    0x1436d8: ('cmp', 'r0, #0x1a00'),
    0x15024c: ('bl', '#0x14b858'),
    0x150254: ('bne', '#0x150260'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x14fe7c: ('bne', '#0x150060'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    for addr in (0x14b850, 0x14b858, 0x14b864, 0x14bab4,
                 0x14ba38, 0x14bdcc, 0x14bbf0, 0x14be58):
        assert im.disasm(addr, addr + 4)[0]['literal']['u32'] == f'0x{B:08x}'
    assert im.u32(0x14c180) == 0x14b860

    branches = im.branch_candidates([0x14b850, 0x14b860, 0x14bab0])
    calls = [int(x['vma'], 16) for x in branches['0x0014b850']]
    assert calls == sorted(CONDITIONAL_ONE + DIRECT_ZERO), calls
    assert branches['0x0014b860'] == []  # saved pointer is separate evidence
    assert [int(x['vma'], 16) for x in branches['0x0014bab0']] == [0x12f240, 0x1436f8]
    for addr in CONDITIONAL_ONE:
        assert (im.disasm(addr, addr + 4)[0]['mnemonic'],
                im.disasm(addr, addr + 4)[0]['operands']) == ('bleq', '#0x14b850')
        assert im.disasm(addr - 4, addr)[0]['operands'] == '#0xf6764'
    for addr in DIRECT_ZERO:
        assert im.disasm(addr, addr + 4)[0]['operands'] == '#0x14b850'

    word_hits = []
    for name, blob in im.blobs.items():
        for i, (value,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
            if value == B:
                word_hits.append(im.span(BASES[name] + 4*i, 4))
    assert [(x['section'], x['vma']) for x in word_hits] == [('text', '0x0014c174')]

    result = {
        'scope': 'Saved-image direct writers, a bounded A32 branch census and local caller windows for B=[c1514a14]. No claim of full alias closure or runtime reachability.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'exact_aligned_B_word_hits': word_hits,
        'branches_to_setter_clearer_and_entry': branches,
        'conditional_one_sites': [f'0x{x:08x}' for x in CONDITIONAL_ONE],
        'direct_zero_sites': [f'0x{x:08x}' for x in DIRECT_ZERO],
        'saved_clear_callback_pointer': im.span(0x14c180, 4),
        'windows': {
            'B_set_get_clear': im.disasm(0x14b850, 0x14b874) + im.disasm(0x58f8, 0x5900) + im.disasm(0x35057c, 0x350588),
            'direct_one_and_guard': im.disasm(0x14bab0, 0x14baf0) + im.disasm(0x1863e8, 0x1863f4),
            'callback_registration_and_zero': im.disasm(0x14b928, 0x14b9b8) + im.disasm(0x14b9bc, 0x14ba40) + im.disasm(0x22480, 0x2248c) + im.disasm(0x14bdc0, 0x14bdd8),
            'direct_one_upstream': im.disasm(0x12f1f4, 0x12f254) + im.disasm(0x1436c8, 0x143700),
            'conditional_setter_contract': im.disasm(0xf6764, 0xf6770) + im.disasm(0x57434, 0x574bc),
            'conditional_setter_calls': [row for a in CONDITIONAL_ONE for row in im.disasm(a-12, a+4)],
            'zero_setter_calls': [row for a in DIRECT_ZERO for row in im.disasm(a-12, a+4)],
            'zero_helper_bodies': im.disasm(0x3ff6b8, 0x3ff6c4) + im.disasm(0x169960, 0x16996c) + im.disasm(0x17258c, 0x17259c),
            'BLE_branch': im.disasm(0x150244, 0x150284) + im.disasm(0x15038c, 0x1503a0) + im.disasm(0x14fe68, 0x14fe80),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f"{len(anchors)} anchors; {len(calls)} direct branches to B setter; exact saved B literal one")


if __name__ == '__main__':
    main()
