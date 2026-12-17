#!/usr/bin/env python3
"""Bounded read-only trace of the word guarding 0xfe27c's base setter."""
import json
from pathlib import Path
import re
import struct
import sys

from trusted_image import BASES, Image, sha


def at(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = [
        (0x9c56c, 'push', '{r4, r5, r6, r7, r8, sl, fp, lr}'),
        (0x9c570, 'sub', 'sp, sp, #0x1b8'),
        (0x9c5a8, 'add', 'r0, sp, #0x1c'),
        (0x9c5ac, 'mov', 'r1, #0x67'),
        (0x9c5b0, 'bl', '#0x18df70'),
        (0x9c608, 'add', 'r1, sp, #4'),
        (0x9c610, 'mov', 'r0, sp'),
        (0x9c614, 'bl', '#0x9bb7c'),
        (0x9bb7c, 'mov', 'r2, #1'),
        (0x9bb80, 'b', '#0x9ba64'),
        (0x3fefdc, 'mov', 'r4, r0'),
        (0x3fefe0, 'mov', 'r5, r1'),
        (0x9c838, 'add', 'r1, sp, #0x10'),
        (0x9c83c, 'add', 'r0, sp, #0x14'),
        (0x9c840, 'bl', '#0x9cfe8'),
        (0x9c8a0, 'add', 'r1, sp, #0xc'),
        (0x9c8b4, 'add', 'r0, sp, #8'),
        (0x9c8b8, 'bl', '#0x9cfe8'),
        (0x9cfe8, 'push', '{r4, r5, r6, r7, lr}'),
        (0x9cfec, 'mov', 'r7, r1'),
        (0x9cff4, 'bl', '#0x9d720'),
        (0x9d720, 'mov', 'r6, r0'),
        (0x9d794, 'strne', 'r0, [r6]'),
        (0x9d0a0, 'strne', 'r0, [r7]'),
        (0x9ca68, 'add', 'r0, sp, #0x1c'),
        (0x9ca6c, 'bl', '#0xfe23c'),
        (0xfe248, 'mov', 'r4, r0'),
        (0xfe26c, 'bl', '#0x2ea12c'),
        (0xfe270, 'bl', '#0xfdf64'),
        (0xfe274, 'bl', '#0x2db444'),
        (0xfe278, 'bl', '#0xfa84'),
        (0xfe27c, 'blne', '#0x2d91e4'),
        (0xfdf64, 'push', '{r4, r5, r6, lr}'),
        (0xfdf90, 'mov', 'r4, #0'),
        (0x2ea130, 'stm', 'ip, {r0, r1}'),
        (0x2db448, 'b', '#0x2e4a48'),
        (0x2e4a50, 'ldr', 'r0, [r1, r0, lsl #2]'),
        (0xfa8c, 'bl', '#0x14dea4'),
        (0x14dea4, 'ldr', 'r0, [r4]'),
        (0x14dea8, 'cmp', 'r0, #0'),
    ]
    checked = [at(im, *row) for row in anchors]
    assert im.disasm(0x2ea12c, 0x2ea130)[0]['literal']['u32'] == '0xc09de058'

    # In this single caller body, enumerate all explicit SP-derived pointer
    # definitions between the zero-helper and the final call. This is a
    # syntactic census, not a transitive proof about every callee side effect.
    body = im.disasm(0x9c5b4, 0x9ca68)
    pointer_defs = []
    pattern = re.compile(r'^(?:r\d+|ip|fp|sl), sp(?:, #(?:0x[0-9a-f]+|\d+))?$')
    for row in body:
        if row['mnemonic'] in ('add', 'mov', 'sub') and pattern.fullmatch(row['operands']):
            pointer_defs.append(row)
    assert [(x['vma'], x['operands']) for x in pointer_defs] == [
        ('0x0009c608', 'r1, sp, #4'),
        ('0x0009c610', 'r0, sp'),
        ('0x0009c634', 'r0, sp, #0x50'),
        ('0x0009c638', 'r1, sp, #0x54'),
        ('0x0009c838', 'r1, sp, #0x10'),
        ('0x0009c83c', 'r0, sp, #0x14'),
        ('0x0009c8a0', 'r1, sp, #0xc'),
        ('0x0009c8b4', 'r0, sp, #8'),
        ('0x0009c8c0', 'r0, sp, #0x11c'),
    ]
    direct_target_stores = [row for row in body
                            if row['mnemonic'].startswith(('str', 'stm'))
                            and re.search(r'\[sp, #0x1[def]\]', row['operands'])]
    assert not direct_target_stores

    direct_calls = im.branch_candidates([0x9c56c, 0xfe23c, 0x2d91e4])
    assert [x['vma'] for x in direct_calls['0x000fe23c']] == ['0x0009ca6c']
    assert [x['vma'] for x in direct_calls['0x002d91e4']] == [
        '0x000fe27c', '0x002d9258']
    assert len(direct_calls['0x0009c56c']) == 5
    saved_pointer_words = {}
    for target in (0xfe23c, 0x2d91e4, 0x2d91fc):
        encoded = struct.pack('<I', target)
        hits = []
        for section, blob in im.blobs.items():
            offset = blob.find(encoded)
            while offset >= 0:
                hits.append(dict(section=section,
                                 vma=f'0x{BASES[section]+offset:08x}'))
                offset = blob.find(encoded, offset + 1)
        assert not hits, (hex(target), hits)
        saved_pointer_words[f'0x{target:08x}'] = hits

    result = dict(
        scope='Direct A32 instructions and selected immediate helpers in 0x9c56c -> 0xfe23c -> 0xfe27c. No full transitive alias/implicit-register proof; runtime guard value unknown.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        direct_sp_pointer_defs_between_zero_and_call=pointer_defs,
        direct_sp_stores_to_target_word=direct_target_stores,
        direct_calls=direct_calls,
        exact_saved_pointer_words=saved_pointer_words,
        windows={
            'caller_zero': im.disasm(0x9c5a4, 0x9c5b8),
            'caller_small_stack_outputs': im.disasm(0x9c600, 0x9c624)
                                          + im.disasm(0x9c830, 0x9c848)
                                          + im.disasm(0x9c89c, 0x9c8c0),
            'first_helper_outputs': im.disasm(0x9ba64, 0x9bb84),
            'second_helper_outputs': im.disasm(0x9cfe8, 0x9d0a8)
                                            + im.disasm(0x9d788, 0x9d7a0),
            'pre_guard': im.disasm(0xfe23c, 0xfe284),
            'pre_guard_callees': im.disasm(0x2ea12c, 0x2ea13c)
                                + im.disasm(0xfdf64, 0xfdf9c)
                                + im.disasm(0x2db444, 0x2db454)
                                + im.disasm(0x2e4a48, 0x2e4a58),
            'guard': im.disasm(0xfa84, 0xfa94)
                     + im.disasm(0x14dea4, 0x14deb0),
        },
        limitations=[
            'A syntactic absence of STR [sp+0x1c] is not a proof against overlapping indirect writes, unusual implicit-register conventions, aliasing globals, interrupts or memory corruption.',
            'The caller passes sp and nearby addresses to helpers; only shown direct helper stores are classified here, not every transitive callee.',
            'The word is known zero immediately after 0x18df70, but no unconditional claim is made for its value at 0xfe27c.',
            'No exact saved pointer word in three sections does not exclude computed or external indirect entry.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('stack word zeroed; no direct target store before guard; indirect effects remain')


if __name__ == '__main__':
    main()
