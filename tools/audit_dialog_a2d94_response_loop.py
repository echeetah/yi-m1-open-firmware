#!/usr/bin/env python3
"""Read-only audit of query 03 08, FIFO response, and a2d94 feedback."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


def check(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = [
        (0xa2cf4, 'ldr', 'r0, [pc, #0x9cc]'),
        (0xa2cf8, 'bl', '#0xf09f8'),
        (0xa2cfc, 'bl', '#0x109e5c'),
        (0xa2d00, 'ldrb', 'r1, [sp, #0x25]'),
        (0xa2d04, 'ldrb', 'r0, [sp, #0x24]'),
        (0xa2d08, 'cmp', 'r1, #0xff'),
        (0xa2d0c, 'beq', '#0xa2d54'),
        (0xa2d44, 'bl', '#0x18dbb0'),
        (0xa2d68, 'bl', '#0xab860'),
        (0xab864, 'and', 'r0, r0, #0xbf'),
        (0xa2d94, 'bl', '#0x109e5c'),
        (0x109e7c, 'mov', 'r0, r4'),
        (0x109e80, 'bl', '#0x2f5b0c'),
        (0x2f5b18, 'bl', '#0x28e08'),
        (0x2fd8a0, 'mov', 'r4, r0'),
        (0x2f5b20, 'bl', '#0x2fd92c'),
        (0x2fd92c, 'ldr', 'r0, [pc, #-0xe0]'),
        (0x2fd930, 'ldr', 'r1, [r0]'),
        (0x2f5b34, 'ldrb', 'r0, [r4, #4]'),
        (0x2f5b38, 'strb', 'r0, [r1, #4]'),
        (0x2f5b3c, 'ldrb', 'r0, [r4, #5]'),
        (0x2f5b40, 'strb', 'r0, [r1, #5]'),
        (0x2f5b58, 'bl', '#0x395ea8'),
        (0x395eac, 'mov', 'r1, #1'),
        (0x2f5b70, 'mov', 'r1, #0x20'),
        (0x2f5b74, 'bl', '#0x1959d4'),
        (0x2f5b78, 'ldr', 'r0, [sp, #4]'),
        (0x2f5b7c, 'tst', 'r0, #0x20'),
        (0x2f5b80, 'bne', '#0x2f5b90'),
        (0x2f5ba0, 'bl', '#0x2fd92c'),
        (0x2f5bb4, 'ldrb', 'r0, [r1, #0xa]'),
        (0x2f5bb8, 'strb', 'r0, [r4, #4]'),
        (0x2f5bbc, 'ldrb', 'r0, [r1, #0xb]'),
        (0x2f5bc0, 'strb', 'r0, [r4, #5]'),
        (0x2f6aa0, 'beq', '#0x2f6ab4'),
        (0x2f6ab0, 'bl', '#0x2f70e4'),
        (0x2f70f0, 'ldrb', 'r1, [r0, #2]'),
        (0x2f70f8, 'ldrb', 'r2, [r0, #3]'),
        (0x2f7120, 'tst', 'r1, #0xf0'),
        (0x2f7124, 'beq', '#0x2f71f4'),
        (0x2f71f4, 'orr', 'r1, r2, r1, lsl #4'),
        (0x2f71f8, 'cmp', 'r1, #0xf4'),
        (0x2f7244, 'cmp', 'r1, #0x74'),
        (0x2f7274, 'cmp', 'r1, #0x38'),
        (0x2f7278, 'bne', '#0x2f72b0'),
        (0x2f727c, 'add', 'r3, r0, #5'),
        (0x2f7280, 'add', 'r2, r0, #4'),
        (0x2f7284, 'add', 'r1, r0, #3'),
        (0x2f7288, 'add', 'r0, r0, #2'),
        (0x2f728c, 'bl', '#0x2f6894'),
        (0x2f7290, 'cmp', 'r0, #0'),
        (0x2f7294, 'strbeq', 'r0, [sp, #0x14]'),
        (0x2f7298, 'moveq', 'r0, #0xff'),
        (0x2f729c, 'strbeq', 'r0, [sp, #0x15]'),
        (0x2f72c8, 'ldrb', 'r3, [sp, #0x14]'),
        (0x2f72cc, 'strb', 'r3, [r0, #0xa]'),
        (0x2f72d0, 'ldrb', 'r3, [sp, #0x15]'),
        (0x2f72d4, 'strb', 'r3, [r0, #0xb]'),
        (0x2f7304, 'ldr', 'r1, [pc, #0x944]'),
        (0x2f7308, 'bl', '#0x2f973c'),
        (0x2f973c, 'ldr', 'r0, [r1]'),
        (0x2f9740, 'mov', 'r1, #0x20'),
        (0x2f730c, 'bl', '#0x19580c'),
        (0x2f68a4, 'ldrb', 'r0, [r4, #0x10e]'),
        (0x2f68b0, 'popeq', '{r4, r5, pc}'),
        (0x2f68b4, 'ldrb', 'r0, [r4, #0xe]'),
        (0x2f68b8, 'strb', 'r0, [ip]'),
        (0x2f68c0, 'ldrb', 'r0, [r0, #0xf]'),
        (0x2f68c4, 'strb', 'r0, [r1]'),
        (0x2f68cc, 'ldrb', 'r0, [r0, #0x10]'),
        (0x2f68d0, 'strb', 'r0, [r2]'),
        (0x2f68d8, 'ldrb', 'r0, [r0, #0x11]'),
        (0x2f68dc, 'strb', 'r0, [r3]'),
        (0x2f68ec, 'strb', 'r0, [r4, #0x10e]'),
        (0x2f6100, 'ldrb', 'r5, [r4, #0x10e]'),
        (0x2f6104, 'cmp', 'r5, #0x40'),
        (0x2f610c, 'strblo', 'r1, [ip, #0xf]'),
        (0x2f6110, 'strblo', 'r2, [ip, #0x10]'),
        (0x2f6114, 'strblo', 'r3, [ip, #0x11]'),
        (0x2f6118, 'strblo', 'r0, [ip, #0xe]'),
        (0x2f6120, 'strblo', 'r0, [r4, #0x10e]'),
        (0x2f7ac0, 'push', '{r1, r4, lr}'),
        (0x2f7ad4, 'orr', 'r3, r0, r1'),
        (0x2f7b1c, 'bl', '#0x2f6f28'),
        (0x2f7b20, 'bl', '#0x2f6070'),
    ]
    checked = [check(im, *x) for x in anchors]
    literals = {0xa2cf4:0x08030002, 0x2fd92c:0xc14616d4,
                0x2f7304:0xc140e604, 0x2f7ac8:0x80ff,
                0x2f7acc:0x02014000}
    for pc,value in literals.items():
        assert im.disasm(pc,pc+4)[0]['literal']['u32']==f'0x{value:08x}'
    assert (8 | (3 << 4)) == 0x38
    assert 0x02014000 | (0x8054 & 0x80ff) == 0x0201c054
    # FIFO entry bytes 02 01 c0 54; the query uses its third/fourth bytes.
    assert 0x0201c054.to_bytes(4,'big') == bytes.fromhex('0201c054')
    assert (0xc0 & 0xbf, 0x54) == (0x80,0x54)
    fifo_callers=im.branch_candidates([0x2f6070])['0x002f6070']
    assert len(fifo_callers)==15
    result=dict(
        scope='Direct response feedback for a2cac query 03 08: bit-0 request, bit-0x20 response, FIFO third/fourth bytes copied into original stack source; runtime queue contents remain unknown.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        literal_expectations={f'0x{pc:08x}':f'0x{value:08x}' for pc,value in literals.items()},
        direct_fifo_caller_candidates=fifo_callers,
        mapping={
            'request_code':'03 08',
            'fifo_entry_offsets':'object+0xe,+0xf,+0x10,+0x11',
            'query_response_byte4':'FIFO entry byte2 (object+0x10)',
            'query_response_byte5':'FIFO entry byte3 (object+0x11)',
            'empty_sentinel_byte4_byte5':'00 ff',
            'example_cyclic_fifo_entry':'02 01 c0 54',
            'example_second_packet':'02 00 0a 00 80 54',
        },
        windows={
            'query_and_first_wrapper':im.disasm(0xa2ce8,0xa2d54),
            'request_copy_wait_and_writeback':im.disasm(0x2f5b0c,0x2f5be0),
            'worker':im.disasm(0x2f6a6c,0x2f6ab4),
            'query_dispatch':im.disasm(0x2f70e4,0x2f713c)+im.disasm(0x2f71f4,0x2f7200)
                            +im.disasm(0x2f7270,0x2f72b4),
            'reply_and_signal':im.disasm(0x2f72b4,0x2f7318)
                               +im.disasm(0x2f973c,0x2f9748),
            'fifo_pop':im.disasm(0x2f6894,0x2f692c),
            'fifo_push':im.disasm(0x2f6070,0x2f6130),
            'known_a0_fifo_candidate':im.disasm(0x2f7ac0,0x2f7b24),
        },
        limitations=[
            'The first wrapper has an explicit writeback path; previous no-direct-store assertion for 2f5b0c is false.',
            'This proves a possible feedback loop if a matching FIFO entry preexists; it does not prove a bootstrap producer or camera delivery.',
            'The other fourteen direct FIFO caller candidates and indirect writers remain to classify, as do task timing and event-bit success.',
        ],
    )
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('query 03 08 reads FIFO byte2/byte3; 2f5b0c directly writes them back to a2cac stack')


if __name__=='__main__':
    main()
