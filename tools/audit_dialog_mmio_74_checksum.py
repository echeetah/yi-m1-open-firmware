#!/usr/bin/env python3
"""Read-only A32 evidence for the four-byte 0x74 response checksum contract."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2fd004, 'mov', 'r0, #7'),
    (0x2fd008, 'strb', 'r0, [sp, #2]'),
    (0x2fd00c, 'mov', 'r0, #4'),
    (0x2fd010, 'strb', 'r0, [sp, #3]'),
    (0x2fda70, 'ldrb', 'r2, [r4, #3]'),
    (0x2fda74, 'ldrb', 'r1, [r4, #2]'),
    (0x2fda7c, 'orr', 'r1, r2, r1, lsl #4'),
    (0x2fda80, 'strb', 'r1, [r5]'),
    (0x2fdb7c, 'tst', 'r4, #1'),
    (0x2fdb80, 'tstne', 'r0, #1'),
    (0x2fdb84, 'beq', '#0x2fdcb8'),
    (0x2fdb94, 'ldrsh', 'r0, [r1]'),
    (0x2fdb98, 'ldr', 'ip, [r2, #0x14]'),
    (0x2fdba0, 'strb', 'ip, [r3, r0]'),
    (0x2fdbb0, 'beq', '#0x2fdbf8'),
    (0x2fdbb4, 'cmp', 'ip, #3'),
    (0x2fdbb8, 'blo', '#0x2fdc1c'),
    (0x2fdbd4, 'ldrb', 'r3, [r3, #3]'),
    (0x2fdbd8, 'ldrb', 'ip, [r6, #7]'),
    (0x2fdbdc, 'cmp', 'r3, ip'),
    (0x2fdbe0, 'moveq', 'r3, #0'),
    (0x2fdbe4, 'movne', 'r3, #1'),
    (0x2fdbec, 'strh', 'r3, [r5]'),
    (0x2fdc08, 'ldrb', 'r6, [r6, #4]'),
    (0x2fdc0c, 'cmp', 'r6, #0x74'),
    (0x2fdc10, 'strbne', 'r6, [r3]'),
    (0x2fdc14, 'ldrb', 'r3, [r3]'),
    (0x2fdc18, 'b', '#0x2fdc44'),
    (0x2fdc24, 'ldrb', 'r6, [r6, #4]'),
    (0x2fdc28, 'cmp', 'r6, #0x80'),
    (0x2fdc30, 'strbhs', 'r6, [r3, r0]'),
    (0x2fdc38, 'ldrb', 'r6, [ip, #3]'),
    (0x2fdc3c, 'ldrb', 'r3, [r3, r0]'),
    (0x2fdc40, 'eor', 'r3, r3, r6'),
    (0x2fdc44, 'strb', 'r3, [ip, #3]'),
    (0x2fdc4c, 'addne', 'r0, r0, #1'),
    (0x2fdc50, 'strhne', 'r0, [r1]'),
    (0x2fdc7c, 'bl', '#0x2fdd48'),
    (0x2fdb0c, 'ldrsh', 'r0, [r1]'),
    (0x2fdb10, 'bl', '#0x3fa4fc'),
    (0x3fa4fc, 'cmp', 'r0, #0'),
    (0x2fdb14, 'bne', '#0x2fdb50'),
    (0x2fdb24, 'ldrb', 'r0, [r6, #4]'),
    (0x2fdb3c, 'ldrb', 'r0, [r6, #5]'),
    (0x2fdb44, 'ldrb', 'r0, [r6, #6]'),
]


def row_for(im, pc):
    return im.disasm(pc, pc + 4)[0]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, mnemonic, operands in ANCHORS:
        row = row_for(im, pc)
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        anchors.append(row)
    assert row_for(im, 0x2fda78)['literal']['u32'] == '0xc1461818'
    assert row_for(im, 0x2fdbfc)['literal']['u32'] == '0xc1461814'
    assert row_for(im, 0x2fdb70)['literal']['u32'] == '0x3008c100'
    examples = []
    for prefix in [(0x11,0x80,0x54),(0x21,0xc0,0x54)]:
        checksum = prefix[0] ^ prefix[1] ^ prefix[2]
        examples.append(dict(response=bytes((*prefix,checksum)).hex(' '),
                             checksum=f'0x{checksum:02x}',
                             wrong_last_byte=bytes((*prefix,checksum^1)).hex(' '),
                             expected_status_if_four_bytes_processed=0,
                             wrong_checksum_status=1))
    assert examples[0]['response']=='11 80 54 c5'
    assert examples[1]['response']=='21 c0 54 b5'
    result = dict(
        scope='A32-local four-byte response checksum for command 0x74 only; no hardware response observation or guest execution.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        literal_references=[row_for(im,x) for x in (0x2fda78,0x2fdbfc,0x2fdb70)],
        examples=examples,
        windows={
            'request':im.disasm(0x2fcffc,0x2fd01c)+im.disasm(0x2fda70,0x2fdaa0),
            'irq_receive_and_validate':im.disasm(0x2fdb6c,0x2fdcb0),
            'copy_gate':im.disasm(0x2fdac4,0x2fdb4c),
        },
        limitations=[
            'Four bytes and IRQ status gates are required for this local completion; static code does not show a real controller response.',
            'A checksum-compatible byte sequence is not proof that the controller can emit it.',
            'This audit does not establish event scheduling or the later GUI/BLE path.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('0x74 response checksum: 11 80 54 c5 and 21 c0 54 b5 are locally valid examples')


if __name__ == '__main__':
    main()
