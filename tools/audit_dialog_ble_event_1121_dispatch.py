#!/usr/bin/env python3
"""Read-only proof that forwarded 0x1121 does not select the 0x1112 ATT branch."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1ec8fc: ('ldr', 'r0, [pc, #0x420]'),
    0x1ec904: ('stmib', 'sp, {r0, r1}'),
    0x1ec908: ('ldr', 'r1, [r6, #0x10]'),
    0x1ec90c: ('str', 'r1, [sp, #0x10]'),
    0x1ec910: ('add', 'r1, sp, #4'),
    0x1ec918: ('bl', '#0x1d5718'),
    0x1d5724: ('ldr', 'r2, [r6]'),
    0x1d5728: ('ldr', 'r0, [pc, #0x210]'),
    0x1d572c: ('subs', 'r2, r2, r0'),
    0x1d5730: ('ldr', 'r0, [pc, #0x20c]'),
    0x1d5734: ('add', 'r0, r0, #0x26'),
    0x1d5738: ('mov', 'r1, #0x12'),
    0x1d573c: ('bl', '#0x18e764'),
    0x1d5740: ('ldr', 'r1, [pc, #0x200]'),
    0x1d5748: ('add', 'r0, r1, r0'),
    0x1d574c: ('mov', 'pc, r0'),
    0x18e778: ('lsr', 'r3, r3, #1'),
    0x18e77c: ('ldrb', 'r4, [r0, r3]'),
    0x18e780: ('cmp', 'r2, r4'),
    0x18e78c: ('lsleq', 'r1, r3, #1'),
    0x18e790: ('addeq', 'r1, r1, #4'),
    0x18e794: ('subeq', 'r0, r0, r1'),
    0x18e798: ('ldrheq', 'r0, [r0]'),
    0x1d5754: ('bl', '#0x1d6404'),
    0x1d5758: ('ldr', 'r1, [r6, #0xc]'),
    0x1d5760: ('bl', '#0x1d4fa4'),
    0x1d5768: ('bl', '#0x1ed364'),
    0x1d5770: ('bl', '#0x1d77ec'),
    0x1d5798: ('ldr', 'r0, [r6, #0xc]'),
    0x1d579c: ('bl', '#0x1d557c'),
    0x1d57a0: ('bl', '#0x1eb9dc'),
    0x1d57b0: ('ldr', 'r0, [r6, #0xc]'),
    0x1d57b4: ('ldrb', 'r1, [r0, #0xc]'),
    0x1d57f8: ('mov', 'r1, r0'),
    0x1d5800: ('bl', '#0x1ed524'),
    0x1d5828: ('ldr', 'r1, [r6, #0xc]'),
    0x1d5830: ('bl', '#0x1d6490'),
    0x1d4fb0: ('ldrb', 'r2, [r1, #0xc]'),
    0x1d557c: ('ldrb', 'r1, [r0, #0xc]'),
    0x1d6490: ('push', '{r4, lr}'),
    0x1d64a8: ('ldrb', 'r1, [r1, #0xc]'),
    0x1ed530: ('ldrb', 'r0, [r4, #0xc]'),
    0x1ed5a4: ('strbeq', 'r1, [r4, #0xee]'),
    0x1e9f7c: ('strb', 'r0, [r1, #0x17c]'),
    0x1da4dc: ('ldr', 'r0, [r5]'),
    0x1da4e4: ('cmp', 'r0, r1'),
    0x1da4fc: ('bne', '#0x1da594'),
    0x1da594: ('ldr', 'r4, [pc, #0x2bc]'),
    0x1da598: ('ldr', 'r2, [r5]'),
    0x1da59c: ('ldr', 'r0, [pc, #0x2b8]'),
    0x1da5a0: ('subs', 'r2, r2, r4'),
    0x1da5a4: ('add', 'r0, r0, #0x24'),
    0x1da5a8: ('mov', 'r1, #0x11'),
    0x1da5ac: ('bl', '#0x18e764'),
    0x1da5b0: ('ldr', 'r1, [pc, #0x2a8]'),
    0x1da5b4: ('add', 'r0, r1, r0'),
    0x1da5b8: ('mov', 'pc, r0'),
    0x1da5bc: ('mov', 'r0, r6'),
    0x1da5e4: ('bne', '#0x1dadf4'),
    0x1da648: ('b', '#0x1dadf4'),
    0x1dab88: ('ldr', 'r1, [pc, #0x128]'),
    0x1dabb8: ('ldr', 'r2, [r5, #0xc]'),
    0x1dabc4: ('bl', '#0x1dcf60'),
    0x1a497c: ('ldreq', 'r0, [pc, #0x1dc]'),
    0x1a4984: ('bleq', '#0x19ed9c'),
    0x1a690c: ('ldreq', 'r0, [pc, #0xf0]'),
    0x1a6914: ('bleq', '#0x19ed9c'),
    0x1a6da8: ('ldr', 'r0, [pc, #0xa8]'),
    0x1a6db0: ('bl', '#0x19ed9c'),
    0x1a72ec: ('ldreq', 'r0, [pc, #0x2b8]'),
    0x1a72f0: ('bleq', '#0x19ed9c'),
    0x19edf4: ('ldr', 'r0, [pc, #0x36c]'),
    0x19edf8: ('ldr', 'r3, [r0]'),
    0x19ee0c: ('blxne', 'r3'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    literals = {
        'event': im.disasm(0x1ec8fc, 0x1ec900)[0]['literal'],
        'switch_base_code': im.disasm(0x1d5728, 0x1d572c)[0]['literal'],
        'key_table_base': im.disasm(0x1d5730, 0x1d5734)[0]['literal'],
        'jump_base': im.disasm(0x1d5740, 0x1d5744)[0]['literal'],
        'downstream_switch_base_code': im.disasm(0x1da594, 0x1da598)[0]['literal'],
        'downstream_key_table_base': im.disasm(0x1da59c, 0x1da5a0)[0]['literal'],
        'downstream_jump_base': im.disasm(0x1da5b0, 0x1da5b4)[0]['literal'],
        'event_1112_producer_1': im.disasm(0x1a497c, 0x1a4980)[0]['literal'],
        'event_1112_producer_2': im.disasm(0x1a690c, 0x1a6910)[0]['literal'],
        'event_1112_producer_3': im.disasm(0x1a6da8, 0x1a6dac)[0]['literal'],
        'event_1112_producer_4': im.disasm(0x1a72ec, 0x1a72f0)[0]['literal'],
        'producer_global_callback': im.disasm(0x19edf4, 0x19edf8)[0]['literal'],
    }
    assert [int(literals[k]['u32'], 16) for k in literals] == [
        0x1121, 0x1101, 0x839724, 0x1d5750, 0x1102, 0x83975c, 0x1da5bc,
        0x1112, 0x1112, 0x1112, 0x1112, 0xc1559d94]
    keys = list(im.read(0x83974a, 0x12))
    assert keys == sorted(keys) and len(keys) == 18
    assert keys[14] == 0x20 == 0x1121 - 0x1101
    offset_address = 0x83974a - (14 * 2 + 4)
    assert offset_address == 0x83972a
    offset = int.from_bytes(im.read(offset_address, 2), 'little')
    assert offset == 0
    downstream_keys = list(im.read(0x839780, 0x11))
    assert downstream_keys == sorted(downstream_keys) and len(downstream_keys) == 17
    downstream_mapping = []
    for index, key in enumerate(downstream_keys):
        address = 0x839780 - (index * 2 + 4)
        branch_offset = int.from_bytes(im.read(address, 2), 'little')
        downstream_mapping.append({
            'index': index, 'key': hex(key), 'event': hex(0x1102 + key),
            'offset_address': f'0x{address:08x}', 'offset': hex(branch_offset),
            'handler': f'0x{0x1da5bc + branch_offset:08x}',
        })
    forwarded = next(x for x in downstream_mapping if x['event'] == '0x1121')
    att_write = next(x for x in downstream_mapping if x['handler'] == '0x001dab88')
    assert forwarded == {
        'index': 12, 'key': '0x1f', 'event': '0x1121',
        'offset_address': '0x00839764', 'offset': '0x0', 'handler': '0x001da5bc'}
    assert att_write == {
        'index': 8, 'key': '0x10', 'event': '0x1112',
        'offset_address': '0x0083976c', 'offset': '0x5cc', 'handler': '0x001dab88'}
    # The helper uses a binary search. Mirror its key comparison, not firmware execution.
    low, high, trace = -1, 18, []
    while True:
        index = (low + 1 + high) >> 1
        key = keys[index]
        trace.append({'index': index, 'key': hex(key)})
        if 0x20 == key:
            assert index == 14
            break
        if 0x20 > key:
            low = index
        else:
            high = index
        assert low + 1 < high
    p_readers = {
        '0x001d4fa4': im.disasm(0x1d4fa4, 0x1d4ff0),
        '0x001d557c': im.disasm(0x1d557c, 0x1d5590),
        '0x001d6490': im.disasm(0x1d6490, 0x1d6508),
    }
    assert not [r for group in p_readers.values() for r in group
                if r['mnemonic'].startswith('str') and
                ('[r1, #0xc]' in r['operands'] or '[r0, #0xc]' in r['operands'])]
    windows = {}
    for name, start, end in (
        ('event_creation_and_forwarding', 0x1ec8fc, 0x1ec93c),
        ('binary_search_helper', 0x18e764, 0x18e7b4),
        ('event_1121_handler', 0x1d5718, 0x1d5840),
        ('mode_reader_1', 0x1d4fa4, 0x1d4ff0),
        ('mode_reader_2', 0x1d557c, 0x1d5590),
        ('mode_reader_3', 0x1d6490, 0x1d6508),
        ('mode_sensitive_branch', 0x1ed524, 0x1ed604),
        ('downstream_dispatch_entry', 0x1da4c0, 0x1da500),
        ('downstream_table_dispatch', 0x1da594, 0x1da5bc),
        ('downstream_event_1121_handler', 0x1da5bc, 0x1da64c),
        ('separate_event_1112_att_handler', 0x1dab88, 0x1dabcc),
        ('direct_1112_producer_1', 0x1a4964, 0x1a4988),
        ('direct_1112_producer_2', 0x1a68f4, 0x1a6918),
        ('direct_1112_producer_3', 0x1a6d94, 0x1a6db4),
        ('direct_1112_producer_4', 0x1a72d0, 0x1a72f4),
        ('producer_callback_handoff', 0x19edf4, 0x19ee10),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': '0x1121 event through both dispatch tables versus the separate 0x1112 ATT branch',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'literals': literals,
        'key_table': {'address': '0x0083974a', 'keys': [hex(x) for x in keys]},
        'binary_search_trace': trace,
        'selected_index': 14,
        'selected_offset_address': f'0x{offset_address:08x}',
        'selected_offset': offset,
        'selected_handler': '0x001d5750',
        'downstream_dispatch_mapping': downstream_mapping,
        'forwarded_0x1121_handler': forwarded,
        'att_write_0x1112_handler': att_write,
        'windows': windows,
        'limits': [
            'This is static control flow for event 0x1121, not an observed pre-pair event.',
            'The 0x1121 sender does not select the 0x1dab88 ATT write handler; that handler is selected by event 0x1112. Earlier claims of a bridge from this sender to 0x1dcf60 are invalid.',
            'The three small direct mode-reader bodies do not write [p+0xc], but other calls in 0x1d5718 and their callees can have alias effects.',
            '0x1ed524 branches by connection state and calls further helpers; a global no-mode-write claim is not established.',
            'Four direct 0x1112 producers hand off to 0x19ed9c, which uses a runtime callback at c1559d94. Its target and the event+0xc pointer origin are not proven here.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows),
                      'key_index': 14, 'handler': '0x001d5750'}, ensure_ascii=False))


if __name__ == '__main__':
    main()
