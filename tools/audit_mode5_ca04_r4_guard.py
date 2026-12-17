#!/usr/bin/env python3
"""Bounded register/path audit for the direct ca04 -> backend selector route."""
import json
from pathlib import Path

from trusted_image import Image


def check(im, addr, mnemonic, operands):
    row = im.disasm(addr, addr+4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
    return row


def main():
    im = Image()
    anchors = [
        (0x1cffc, 'mov', 'r4, #0'),
        (0x1d25c, 'mov', 'r0, r6'),
        (0x1d260, 'bl', '#0xb1c28'),
        (0xb1c28, 'push', '{r4, lr}'),
        (0xb1c54, 'bl', '#0xb172c'),
        (0xb1c58, 'movs', 'r4, r0'),
        (0xb1c60, 'beq', '#0xb1c84'),
        (0xb1c7c, 'bl', '#0xb1930'),
        (0xb172c, 'push', '{r4, r5, r6, lr}'),
        (0xb1734, 'bl', '#0xb1fe8'),
        (0xb1ff0, 'bl', '#0x30fa6c'),
        (0x30fa6c, 'mov', 'r4, #0'),
        (0x30fa70, 'cmp', 'r0, #1'),
        (0xb1744, 'mov', 'r5, r4'),
        (0xb1750, 'mov', 'r6, r4'),
        (0xb1754, 'strbeq', 'r6, [r1, #0xc]'),
        (0xb1758, 'moveq', 'r0, #1'),
        (0xb175c, 'popeq', '{r4, r5, r6, pc}'),
        (0xb17e8, 'mov', 'r0, #2'),
        (0xb1800, 'mov', 'r0, #1'),
        (0xb1804, 'subs', 'r0, r0, #1'),
        (0xb1818, 'moveq', 'r4, #0'),
        (0xb181c, 'beq', '#0xb1838'),
        (0xb182c, 'moveq', 'r4, #1'),
        (0xb1830, 'cmp', 'r5, #0'),
        (0xb1834, 'beq', '#0xb17cc'),
        (0xb1838, 'b', '#0x11b98'),
        (0x11b98, 'mov', 'r0, r4'),
        (0xb1940, 'ldrb', 'r0, [r3, #0xc]'),
        (0xb19a0, 'mov', 'r0, #5'),
        (0xb19c4, 'bl', '#0xb4cf0'),
        (0x3fd798, 'cmp', 'r1, #1'),
        (0x3fd7a0, 'strbeq', 'r1, [r2, #0xc]'),
        (0x3fd7b0, 'moveq', 'r1, #3'),
        (0x3fd7c4, 'mov', 'r0, #3'),
        (0x3fd7c8, 'strb', 'r0, [r2, #0xc]'),
        (0x3fd7e8, 'bl', '#0xb1c28'),
    ]
    for a,m,o in anchors:
        check(im,a,m,o)
    # For event 0xca04 the computed jump is directly to 0x1d25c, bypassing
    # the other-case write to r4 at 0x1d214. More decisively, 0x30fa6c
    # explicitly sets r4=0 inside the b172c guard before r5/r6 are copied.
    assert [r for r in im.disasm(0xb1c28,0xb1c58)
            if r['operands'].startswith('r4,')] == []
    assert check(im,0xb1018,'push','{r4, r5, r6, lr}')
    assert check(im,0xb1364,'popne','{r4, r5, r6, pc}')
    assert check(im,0xb1380,'pop','{r4, r5, r6, pc}')
    assert check(im,0xb1430,'push','{r4, r5, r6, r7, sl, lr}')
    assert check(im,0xb1688,'pop','{r4, r5, r6, r7, sl, lr}')
    callers = im.branch_candidates((0xb1c28,0xb1930))
    assert [x['vma'] for x in callers['0x000b1c28']] == ['0x0001d260','0x003fd7e8']
    assert [x['vma'] for x in callers['0x000b1930']] == ['0x000b1c7c']
    data = {
        'scope': 'direct ca04 event route and explicit r4=0 assignment in b172c callee 30fa6c; no claim about later indirect callee RAM side effects or alternative entrants to b1930',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'event_path_entry_r4': 0,
        'b172c_entry_r5_r6_if_r4_zero': [0,0],
        'early_return': {'result': 1, 'runtime_preference_written': 0},
        'late_explicit_return': {'result': 0, 'preference_preserved_or_other_callee_side_effects_unknown': True},
        'late_r4_one_branch': 'backedge at b1834 because r5 remains zero in direct body',
        'direct_callers': callers,
        'anchors': [im.disasm(a,a+4)[0] for a,_,_ in anchors],
        'disassembly': {name: im.disasm(a,b) for name,(a,b) in {
            'event_dispatch_entry': (0x1cfd8,0x1d020),
            'event_case': (0x1d250,0x1d268),
            'router_gate': (0xb1c28,0xb1c90),
            'preference_guard': (0xb172c,0xb183c),
            'guard_zero_helper': (0xb1fe8,0xb1ff8),
            'guard_comparison_helper': (0x30fa6c,0x30fa78),
            'guard_return_helper': (0x11b98,0x11ba0),
            'backend_select': (0xb1930,0xb19cc),
            'setter_selector': (0x355a5c,0x355a68),
            'call_selector': (0xc191c,0xc1938),
            'second_caller': (0x3fd778,0x3fd7ec),
        }.items()},
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-ca04-r4-guard-175-v3.json'
    out.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out), 'anchors':len(anchors),
                      'direct_ca04_early_preference_value':0}))


if __name__ == '__main__':
    main()
