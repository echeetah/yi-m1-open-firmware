#!/usr/bin/env python3
"""Read-only audit joining raw 0xc30f to event 0x10070 and BLE C writer."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1cfe8, 'ldr', 'r7, [pc, #0xdc]', 0xc30e),
    (0x1cfec, 'ldrh', 'r6, [sl]'),
    (0x1d358, 'cmp', 'r6, r7'),
    (0x1d35c, 'beq', '#0x1d36c'),
    (0x1d360, 'bl', '#0x2a2e8'),
    (0x1d364, 'cmp', 'r0, #0'),
    (0x1d368, 'bne', '#0x1d384'),
    (0x1d374, 'ldr', 'r0, [pc, #0xb04]', 0x10071),
    (0x1d37c, 'bl', '#0x2547c'),
    (0x1d384, 'add', 'r0, r7, #1'),
    (0x1d388, 'cmp', 'r6, r0'),
    (0x1d38c, 'bne', '#0x1d5ac'),
    (0x1d3a0, 'bl', '#0x2b224'),
    (0x1d400, 'ldr', 'r0, [pc, #0xa80]', 0x10070),
    (0x1d404, 'mov', 'r2, #4'),
    (0x1d408, 'bl', '#0x2547c'),
    (0x2b224, 'ldr', 'r1, [pc, #-0x6cc]', 0xc1409898),
    (0x2b228, 'ldr', 'r0, [r1]'),
    (0x254a0, 'str', 'r4, [sp]'),
    (0x254c4, 'ldr', 'r2, [pc, #0x6dc]', 0xc14e1248),
    (0x254d0, 'bl', '#0x126d88'),
    (0x252b0, 'ldr', 'r2, [pc, #0x8f0]', 0xc14e1248),
    (0x25310, 'tst', 'r0, #0x10000'),
    (0x25314, 'ldrne', 'r1, [pc, #0x8a0]', 0xc14c7df2),
    (0x25318, 'andne', 'r0, r0, #0xff'),
    (0x2531c, 'ldrbne', 'r0, [r1, r0]'),
    (0x25328, 'bleq', '#0x14e3ac'),
    (0x14e424, 'bl', '#0x14df54'),
    (0x14df6c, 'ldr', 'r0, [r5]'),
    (0x14dfb8, 'subs', 'r1, r1, #0xf'),
    (0x14dfbc, 'beq', '#0x14e1e0'),
    (0x14e1f0, 'bl', '#0x14e8ac'),
    (0x14e1f4, 'bl', '#0x14e770'),
    (0x14e1fc, 'bleq', '#0x14e7c4'),
    (0x14e8b4, 'ldr', 'r4, [pc, #0x43c]', 0xc09c1c54),
    (0x14e8bc, 'add', 'r0, r4, #8'),
    (0x14e8c0, 'bl', '#0x265b8'),
    (0x265dc, 'bl', '#0x2a2e8'),
    (0x265e4, 'beq', '#0x2664c'),
    (0x265e8, 'bl', '#0x2b224'),
    (0x26618, 'bl', '#0xf13a4'),
    (0x2663c, 'bl', '#0xf13a4'),
    (0x26644, 'movne', 'r0, #4'),
    (0x26648, 'moveq', 'r0, #6'),
    (0x2664c, 'str', 'r0, [r4]'),
    (0x14e770, 'mov', 'r2, #8'),
    (0x14e69c, 'ldr', 'r1, [pc, #0x654]', 0xc09c1c54),
    (0x14e6a0, 'ldr', 'r0, [r1, r2]'),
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
    # The sequential subtraction chain selects 0x14e1e0 for 0x10070.
    steps = [0x10, 0x49, 9, 0xffbe, 0x40, 1, 0xf]
    assert sum(steps) == 0x10070
    assert (0x10070 & 0xff) == 0x70
    assert 0xc14c7df2 + 0x70 == 0xc14c7e62
    # A consistent local witness, conditional on delivery and unchanged state:
    # raw c30f, nonzero 0x2a2e8, status 0 at producer and consumer.
    assert 0xc30f == 0xc30e + 1
    assert {4, 6}.isdisjoint({1})
    result = dict(
        scope='Conditional saved-code join raw c30f -> 0x10070 -> C writer; no live device.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        raw_split=im.disasm(0x1d350, 0x1d410),
        sender=im.disasm(0x2547c, 0x254dc),
        receiver_filter=im.disasm(0x25304, 0x2532c),
        event_dispatch=im.disasm(0x14df6c, 0x14dfc8) + im.disasm(0x14e1e0, 0x14e208),
        c_writer=im.disasm(0x14e8ac, 0x14e8c4) + im.disasm(0x265b8, 0x26654),
        derived=dict(raw_halfword='0x0000c30f', sender_event='0x00010070',
                     queue_handle_slot='0xc14e1248', receive_filter_byte='0xc14c7e62',
                     c_word='0xc09c1c5c',
                     coherent_witness={'producer_2a2e8': 'nonzero', 'consumer_2a2e8': 'nonzero',
                                       'status_c1409898': 0, 'writer_result': '4 or 6, both !=1'}),
        limitations=[
            'Raw c30f is not identified as a specific physical button; the earlier dispatcher and queue gates remain conditional.',
            '0x2a2e8 and status c1409898 are sampled at separate times; the witness assumes consistent results, not a measured state.',
            'The 0x10070 queue path requires c14c7e62=0, a runtime byte outside the saved sections.',
            'The 0x265b8 writer has its own guards; 0x1497ec and later handlers may change state.',
            'C != 1 at one point does not prove it persists until a later external BLE ...a0 write or passes the inner guard.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('raw 0x10070 to BLE C conditional join verified')


if __name__ == '__main__':
    main()
