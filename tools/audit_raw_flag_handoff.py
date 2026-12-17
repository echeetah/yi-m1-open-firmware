#!/usr/bin/env python3
"""Bounded saved-code audit of the raw status-2 bit-0x20 handoff."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1e7f0, 'cmp', 'r7, #2'),
    (0x1e7f4, 'bhs', '#0x1ea90'),
    (0x1e800, 'ldr', 'r2, [pc, #0x620]', 0x00440a94),
    (0x1e82c, 'ldr', 'r3, [pc, #0x5f8]', 0xc140e610),
    (0x1e834, 'ldr', 'r0, [r0, #8]'),
    (0x1e838, 'ldr', 'r4, [r3]'),
    (0x1e84c, 'ldreq', 'r0, [pc, #0x5dc]', 0xc140e614),
    (0x1e850, 'ldreq', 'r4, [r0]'),
    (0x1ea3c, 'tst', 'r6, #8'),
    (0x1ea44, 'bl', '#0x1ef30'),
    (0x1ef30, 'mov', 'r0, r4'),
    (0x1ef34, 'mov', 'r1, #0x20'),
    (0x1eec8, 'bl', '#0x19580c'),
    (0x195818, 'cmp', 'r1, #0x12c'),
    (0x195824, 'ldr', 'r1, [pc, #0x244]', 0xc15cbad4),
    (0x195828, 'rsb', 'r0, r0, r0, lsl #2'),
    (0x19582c, 'add', 'r4, r1, r0, lsl #3'),
    (0x195838, 'ldr', 'r0, [r4, #8]'),
    (0x195844, 'ldrne', 'r0, [r4, #0x14]'),
    (0x19584c, 'orrne', 'r0, r0, r5'),
    (0x195850, 'strne', 'r0, [r4, #0x14]'),
    (0x195860, 'mov', 'r0, r5'),
    (0x195864, 'ldr', 'r5, [r5]'),
    (0x195868, 'ldr', 'r6, [r0, #0x3c]'),
    (0x19586c, 'ldr', 'r7, [r0, #0x40]'),
    (0x195870, 'ldr', 'r1, [r4, #0x14]'),
    (0x1958a0, 'ldr', 'r2, [r0, #0x44]'),
    (0x1958a4, 'str', 'r1, [r2]'),
    (0x1958a8, 'bl', '#0x3cf0'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for item in ANCHORS:
        address, mnemonic, operands = item[:3]
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if len(item) == 4:
            assert int(row['literal']['u32'], 16) == item[3], row
        anchors.append(row)
    data = dict(
        scope='Only the conditional 0x1e7c8 bit-8 path to 0x19580c and its immediate flag/waiter machinery.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        windows=[
            dict(label='handle_selection', rows=im.disasm(0x1e7f0, 0x1e85c)),
            dict(label='bit8_branch', rows=im.disasm(0x1ea28, 0x1ea50)),
            dict(label='flag_and_waiters', rows=im.disasm(0x19580c, 0x1958e0)),
        ],
        derived={
            'event_handle_ram_sources': ['0xc140e610', '0xc140e614'],
            'handle_selector_table_base': '0x00440a94',
            'flag_registry_base': '0xc15cbad4',
            'flag_registry_stride': 24,
            'flag_mask': '0x20',
            'conditional_flag_store': '0x195850: [entry+0x14] |= 0x20 when [entry+8] != 0',
            'waiter_notification': '0x1958a4 writes matching waiter output and 0x1958a8 calls 0x3cf0 under per-waiter checks',
        },
        limitations=[
            'Runtime value of either handle and selected table entry is unknown.',
            'The body of 0x1e7c8 has earlier gates and other outcomes; this is a conditional route.',
            'The waiter list is in RAM. This audit does not identify a waiter that constructs GUI_event[+8]=0x400d0/1.',
            'A flag bit is not itself a GUI event or proof of no-touch pairing.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw status-2 event-flag handoff anchors verified')


if __name__ == '__main__':
    main()
