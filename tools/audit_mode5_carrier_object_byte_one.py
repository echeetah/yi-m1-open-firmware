#!/usr/bin/env python3
"""Prove the local write of byte 1 before one direct 3d7800 entry."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x355f1c: ('push', '{r4, lr}'),
    0x355f2c: ('ldr', 'r4, [pc, #0x2d0]'),
    0x355f38: ('bl', '#0x327c3c'),
    0x355f3c: ('bl', '#0x3d8d84'),
    0x355f40: ('bl', '#0x327c3c'),
    0x355f44: ('bl', '#0x3d7800'),
    0x327c3c: ('mov', 'r1, r4'),
    0x327c40: ('mov', 'r0, #1'),
    0x327c44: ('mov', 'pc, lr'),
    0x3d8d58: ('subs', 'r0, r0, #1'),
    0x3d8d5c: ('subs', 'r0, r0, #1'),
    0x3d8d60: ('bls', '#0x3d8d80'),
    0x3d8d80: ('b', '#0x55a8'),
    0x55a8: ('mov', 'r0, #1'),
    0x55ac: ('bx', 'lr'),
    0x3d8d84: ('push', '{r4, lr}'),
    0x3d8d88: ('mov', 'r4, r1'),
    0x3d8d8c: ('bl', '#0x3d8d58'),
    0x3d8d90: ('str', 'r0, [r4, #0x148]'),
    0x3d8d94: ('pop', '{r4, pc}'),
    0x3d7800: ('push', '{r4, r5, r6, r7, lr}'),
    0x3d7810: ('bl', '#0x3ffe50'),
    0x3ffe50: ('mov', 'r4, r1'),
    0x3d6184: ('cmp', 'r0, #1'),
    0x3d6188: ('beq', '#0x3d61d8'),
    0x3d61d8: ('ldrb', 'r0, [r1, #0x120]'),
    0x3d61dc: ('cmp', 'r0, #1'),
    0x3d61e0: ('movne', 'r0, #1'),
    0x3d61e4: ('moveq', 'r0, #2'),
    0x3d61ec: ('b', '#0x36017c'),
    0x36017c: ('asr', 'r0, r0, #0x10'),
    0x3d780c: ('ldr', 'r7, [pc, #0x734]'),
    0x3d782c: ('mov', 'r0, r6'),
    0x3d7828: ('ldr', 'ip, [r7, r0, lsl #2]'),
    0x3d7830: ('blx', 'ip'),
    0x3d78ac: ('bl', '#0x3dd268'),
    0x3dd270: ('ldrb', 'r0, [r4, #0x148]'),
    0x3d796c: ('bl', '#0x3d5d40'),
    0x3d5d40: ('ldrb', 'r1, [r4, #0x148]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x355f2c, 0x355f30)[0]['literal']['u32'] == '0xc146f5e0'
    assert im.disasm(0x3d780c, 0x3d7810)[0]['literal']['u32'] == '0xc09e3724'
    assert 0xc146f5e0 + 0x148 == 0xc146f728
    # For input r0=1, the second subtraction is 0-1: carry=0, hence LS.
    first = (1-1) & 0xffffffff
    second = (first-1) & 0xffffffff
    borrow_on_second = first < 1
    assert first == 0 and second == 0xffffffff and borrow_on_second
    assert [x['vma'] for x in im.branch_candidates([0x3d7800])['0x003d7800']] == [
        '0x00355f44', '0x003d7cf8', '0x003d8158']
    # The immediate second 327c3c call re-establishes input r1 and r0.
    assert [x['vma'] for x in im.disasm(0x355f3c, 0x355f48)
            if x['mnemonic'].startswith('bl')] == [
                '0x00355f3c', '0x00355f40', '0x00355f44']
    first_callback_targets = [im.u32(0xc09e3724+4*i) for i in (1, 2)]
    assert first_callback_targets == [0x3dde3c, 0x3df6ac]
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-index-origins-242-v3.json'
    evidence = {
        'scope': 'One direct 355f44 entry into 3d7800, through immediate field write; preservation inside 3d7800 not proved',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_242_v3_sha256': sha(prior.read_bytes()),
        'anchors': anchors,
        'object_base': '0xc146f5e0',
        'field_address': '0xc146f728',
        'validator_input': 1,
        'validator_result_on_this_input': 1,
        'object_field_byte_at_355f44_entry': 1,
        'first_indirect_call_in_3d7800': '0x003d7830',
        'first_indirect_selector': '1 unless byte [object+0x120]==1, otherwise 2',
        'first_indirect_targets_from_saved_table': [f'0x{x:08x}' for x in first_callback_targets],
        'limits': [
            'The field may change inside 3d7800 before the reads at 3d78ac and 3d796c; first callback targets are identified but their transitive effects and later callbacks are unclosed.',
            'The other two direct branches to 3d7800 and computed callers are not bounded by this witness.',
            'This is a RAM object field, not a demonstrated writer of persisted preference or mode 5 selection.',
            'No camera or firmware code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'field_address': evidence['field_address'],
                      'entry_byte': 1}))


if __name__ == '__main__':
    main()
