#!/usr/bin/env python3
"""Read-only evidence for the two early guards inside 0x14fe54(1)."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha

BASE = 0xc1433f70
STAGE = BASE + 0x24
PENDING = BASE + 0x4d8
UUID_TABLE = 0xc09c3828
ANCHORS = {
    0x14fe60: ('ldr', 'r6, [pc, #-0x60]'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe70: ('cmp', 'r0, #1'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
    0x14fe78: ('cmpne', 'r0, #1'),
    0x14fe7c: ('bne', '#0x150060'),
    0x14fe8c: ('ldr', 'r0, [r6, #0x4d8]'),
    0x14fea8: ('str', 'r0, [r6, #0x4d8]'),
    0x150004: ('str', 'r0, [r6, #0x4d8]'),
    0x15005c: ('str', 'r0, [r6, #0x24]'),
    0x14f958: ('ldr', 'r4, [pc, #-0xd4]'),
    0x14f970: ('cmp', 'r0, #0'),
    0x14f974: ('bne', '#0x14f9d0'),
    0x14f9b8: ('mov', 'r5, #1'),
    0x14f9bc: ('str', 'r5, [r4, #0x4d8]'),
    0x14f9c0: ('mov', 'r0, r5'),
    0x14f9c4: ('bl', '#0x1862fc'),
    0x14fb18: ('bl', '#0x1917d0'),
    0x14fb1c: ('mov', 'r4, r0'),
    0x14fb74: ('subs', 'r1, r4, #1'),
    0x14fb80: ('add', 'r0, pc, #4'),
    0x14fb84: ('ldrb', 'r0, [r0, r1]'),
    0x14fb88: ('add', 'pc, pc, r0, lsl #2'),
    0x14fbc8: ('add', 'r0, sp, #0x34'),
    0x14fbcc: ('bl', '#0x14f938'),
    0x150204: ('mov', 'r0, #7'),
    0x150208: ('bl', '#0x150838'),
    0x15020c: ('bne', '#0x15022c'),
    0x150224: ('bl', '#0x14fad8'),
    0x150838: ('mov', 'r4, lr'),
    0x15083c: ('bl', '#0x163d78'),
    0x150848: ('bl', '#0x1902f8'),
    0x163d78: ('ldr', 'r1, [pc, #0x144]'),
    0x163d7c: ('rsb', 'r0, r0, r0, lsl #3'),
    0x163d80: ('add', 'r0, r1, r0, lsl #2'),
    0x150100: ('bl', '#0x14ebec'),
    0x150104: ('bl', '#0xe948'),
    0x150110: ('add', 'r1, pc, #4'),
    0x150114: ('bl', '#0x3bfe18'),
    0x150118: ('add', 'pc, pc, r1, lsl #2'),
    0x1507b0: ('mov', 'r0, #6'),
    0x1507b4: ('bl', '#0x150838'),
    0x1507b8: ('ldreq', 'r1, [pc, #0x70]'),
    0x1507bc: ('ldreq', 'r0, [r5, #4]'),
    0x1507c0: ('streq', 'r0, [r1, #0x58]'),
    0x1507c4: ('moveq', 'r0, #1'),
    0x1507c8: ('streq', 'r0, [r1, #0x24]'),
    0x15080c: ('ldr', 'r1, [pc, #0x1c]'),
    0x150814: ('str', 'r0, [r1, #0x24]'),
    0x150164: ('stm', 'r0, {r1, r2, r3, ip}'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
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
    for addr in (0x14fe60, 0x14f958, 0x1507b8, 0x15080c, 0x163d78):
        want = BASE if addr != 0x163d78 else UUID_TABLE
        assert im.disasm(addr, addr + 4)[0]['literal']['u32'] == f'0x{want:08x}'
    assert PENDING == 0xc1434448 and STAGE == 0xc1433f94
    assert im.read(0x15011c, 16).hex() == '0300be0105000b0050011f00a401bb01'
    offsets = struct.unpack('<8H', im.read(0x15011c, 16))
    assert 0x150120 + offsets[5] * 4 == 0x15019c
    assert 0x150120 + offsets[6] * 4 == 0x1507b0
    assert im.read(0x14fb8c, 10).hex() == '02050b0e11494e567378'
    assert 0x14fb90 + im.read(0x14fb8c + 3, 1)[0] * 4 == 0x14fbc8
    assert im.read(UUID_TABLE + 6 * 28, 16).hex() == '4946deb6385084a87b47ad25a76d1041'
    assert im.read(UUID_TABLE + 7 * 28, 16).hex() == '4946deb6385084a87b47ad25ad6d1041'
    calls = im.branch_candidates([0x14fad8, 0x14f938, 0x14fe54])
    assert [x['vma'] for x in calls['0x0014fad8']] == ['0x00150224']
    assert [x['vma'] for x in calls['0x0014f938']] == ['0x0014fbcc']
    assert [x['vma'] for x in calls['0x0014fe54']] == [
        '0x00150390', '0x00185f14', '0x00185fac', '0x00185fe4']
    result = {
        'scope': 'Saved-image immediate guard writers and direct A32 call-sites. Not whole-program alias or runtime reachability.',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'guard_addresses': {'stage': f'0x{STAGE:08x}', 'pending': f'0x{PENDING:08x}'},
        'guard_words_in_saved_sections': 'unmapped BSS/runtime RAM',
        'anchors': anchors,
        'subtype_switch': {'bytes': im.span(0x15011c, 16),
                           'subtype5_target': '0x0015019c',
                           'subtype6_target': '0x001507b0'},
        'parsed_value_switch': {'bytes': im.span(0x14fb8c, 10),
                                'value4_target': '0x0014fbc8'},
        'uuid_rows': {'index6_a7': im.span(UUID_TABLE + 6 * 28, 28),
                      'index7_dad': im.span(UUID_TABLE + 7 * 28, 28)},
        'direct_branch_candidates': calls,
        'windows': {
            'guard': im.disasm(0x14fe54, 0x14feac),
            'pending_one_chain': im.disasm(0x14f938, 0x14f9d0) +
                                 im.disasm(0x14fb70, 0x14fbd4) +
                                 im.disasm(0x1501f4, 0x150228),
            'stage_one_chain': im.disasm(0x1500fc, 0x150120) +
                               im.disasm(0x1507b0, 0x1507d0) +
                               im.disasm(0x150838, 0x150854) +
                               im.disasm(0x163d78, 0x163d88),
            'other_local_writes': im.disasm(0x150150, 0x150170) +
                                  im.disasm(0x150000, 0x150008) +
                                  im.disasm(0x150050, 0x150060) +
                                  im.disasm(0x150808, 0x150818),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} anchors; subtype 5/6 and parsed value 4; UUID rows 6/7')


if __name__ == '__main__':
    main()
