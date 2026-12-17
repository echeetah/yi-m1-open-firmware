#!/usr/bin/env python3
"""Read-only audit of the state callback that queues BLE setup at 0x280ac."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x15006c: ('ldr', 'r1, [r0]'),
    0x150070: ('ldr', 'r2, [pc, #0x270]'),
    0x150074: ('subs', 'r1, r1, r2'),
    0x150078: ('beq', '#0x150094'),
    0x150094: ('bl', '#0x163c60'),
    0x150168: ('bl', '#0x163d54'),
    0x163be8: ('push', '{r0, lr}'),
    0x163bec: ('bl', '#0x163f10'),
    0x163bf0: ('ldreq', 'r0, [pc, #0x2c4]'),
    0x163bf4: ('bl', '#0x163f4c'),
    0x163bf8: ('bleq', '#0x26e7c'),
    0x163f10: ('ldr', 'r0, [r0]'),
    0x163f14: ('cmp', 'r0, #1'),
    0x163f4c: ('streq', 'r0, [sp]'),
    0x163f50: ('moveq', 'r0, sp'),
    0x163c3c: ('ldr', 'r0, [pc, #0x27c]'),
    0x163c08: ('bl', '#0x163f10'),
    0x163c0c: ('bne', '#0x163c5c'),
    0x163c44: ('str', 'r0, [sp]'),
    0x163c48: ('ldr', 'r3, [pc, #0x274]'),
    0x163c58: ('bl', '#0x26eb4'),
    0x163ce4: ('ldr', 'r0, [pc, #0x1fc]'),
    0x163ce8: ('str', 'r0, [sp, #0x14]'),
    0x163d2c: ('bl', '#0x26e64'),
    0x26ebc: ('ldrne', 'r0, [pc, #0x698]'),
    0x26ec0: ('movne', 'r2, #0x20'),
    0x28198: ('ldr', 'r0, [pc, #-0x74]'),
    0x2819c: ('mov', 'r2, #0x20'),
    0x281a0: ('bl', '#0x18dbb0'),
    0x163d48: ('ldreq', 'r1, [pc, #0x1a4]'),
    0x163d4c: ('bl', '#0xef518'),
    0x163d50: ('b', '#0x163bf0'),
    0x163d60: ('ldr', 'r0, [pc, #0x190]'),
    0x163d64: ('bl', '#0x3b4590'),
    0x163d68: ('bl', '#0x26e90'),
    0x3b4590: ('str', 'r0, [sp]'),
    0x3b4594: ('mov', 'r0, sp'),
    0x26e94: ('movs', 'r1, r0'),
    0x26e98: ('ldrne', 'r0, [pc, #0x6b4]'),
    0xef518: ('moveq', 'r0, #0'),
    0xef51c: ('streq', 'r0, [r1]'),
    0xef520: ('mov', 'pc, lr'),
    0x26e7c: ('str', 'lr, [sp, #-4]!'),
    0x26e80: ('movs', 'r1, r0'),
    0x26e84: ('ldrne', 'r0, [pc, #0x6c4]'),
    0x26e88: ('movne', 'r2, #4'),
    0x26e8c: ('b', '#0x26e74'),
    0x26e74: ('blne', '#0x26c94'),
    0x26ca8: ('mov', 'r3, #0x15'),
    0x26cb0: ('str', 'r0, [sp, #0x208]'),
    0x26cdc: ('ldr', 'r0, [r2]'),
    0x26ce0: ('mov', 'r2, #0x20c'),
    0x26ce4: ('bl', '#0x126d88'),
    0x280ac: ('push', '{r0, r4, lr}'),
    0x280b4: ('bl', '#0x27adc'),
    0x27af0: ('bl', '#0x19a364'),
    0x27af8: ('bne', '#0x27bdc'),
    0x27b38: ('bl', '#0x19ab58'),
    0x27b40: ('bne', '#0x27bdc'),
    0x27b48: ('bl', '#0x19b2e0'),
}

LITERALS = {
    0x150070: 0x10020,
    0x163bf0: 0x163bbc,
    0x163c3c: 0x163be8,
    0x163c48: 0xc09c3828,
    0x163ce4: 0x163c00,
    0x26ebc: 0x28188,
    0x28198: 0xc1413b54,
    0x26e84: 0x280ac,
    0x163d60: 0x163d40,
    0x26e98: 0x280bc,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, value in LITERALS.items():
        assert int(im.disasm(pc, pc+4)[0]['literal']['u32'], 16) == value
    callers = im.branch_candidates([0x163be8, 0x163bf0, 0x26e7c, 0x280ac, 0x27adc, 0x163d40])
    assert not callers['0x00163be8']
    assert [x['vma'] for x in callers['0x00163bf0']] == ['0x00163d50']
    assert [x['vma'] for x in callers['0x00026e7c']] == ['0x00163bf8']
    assert not callers['0x000280ac']
    assert [x['vma'] for x in callers['0x00027adc']] == ['0x000280b4']
    windows = {}
    for name, start, end in (
        ('saved_descriptor_builder', 0x163c00, 0x163c60),
        ('outer_event_selector', 0x150064, 0x15009c),
        ('builder_registration', 0x163cd8, 0x163d34),
        ('state_callback', 0x163be8, 0x163c00),
        ('state_word_check', 0x163f10, 0x163f1c),
        ('conditional_arg', 0x163f4c, 0x163f58),
        ('other_entry', 0x163d40, 0x163d54),
        ('other_entry_registration', 0x163d54, 0x163d70),
        ('stack_pointer_helper', 0x3b4590, 0x3b459c),
        ('other_queue_wrapper', 0x26e90, 0x26ea0),
        ('flag_preserving_helper', 0xef518, 0xef524),
        ('setup_queue_wrapper', 0x26e74, 0x26e90),
        ('descriptor_queue_wrapper', 0x26eb4, 0x26ec8),
        ('queue_write', 0x26c94, 0x26cf8),
        ('descriptor_stage', 0x28188, 0x281a8),
        ('queued_callback', 0x280ac, 0x280bc),
        ('setup_start', 0x27adc, 0x27b54),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Conditional saved-code route to enqueue and call BLE setup; no runtime availability assertion',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literal_values': {f'0x{pc:08x}': f'0x{value:08x}' for pc, value in LITERALS.items()},
        'aligned_immediate_branch_candidates': callers,
        'windows': windows,
        'local_state_cases': [
            {'incoming_word_at_r0': 0, '0x163be8_queues_0x280ac': False,
             '0x163d40_queues_0x280ac': False},
            {'incoming_word_at_r0': 1, '0x163be8_queues_0x280ac': True,
             '0x163d40_queues_0x280ac': True,
             'condition': 'Helpers 0x163f4c and 0xef518 preserve Z=1; 0x26c94 queue write and delivery still must succeed.'},
            {'incoming_word_at_r0': 2, '0x163be8_queues_0x280ac': False,
             '0x163d40_queues_0x280ac': False},
        ],
        'limits': [
            'The producer that invokes the saved function pointer 0x163be8 is not established by this audit.',
            'The 0x163d40 branch preserves the state-word comparison flags through 0xef518, but invocation of the registered callback is not shown.',
            'No first-pair ATT authorization or camera runtime state is measured.',
            'Direct aligned A32 branch census excludes indirect calls and runtime mutations.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} A32 anchors; state word 1 selects conditional queueing of 0x280ac')


if __name__ == '__main__':
    main()
