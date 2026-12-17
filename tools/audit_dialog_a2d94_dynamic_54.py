#!/usr/bin/env python3
"""Read-only audit of the dynamic 0xa2d94 packet source for index a0/8054."""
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
        (0xa2cac, 'push', '{r4, r5, r6, r7, r8, sl, fp, lr}'),
        (0xa2cb0, 'sub', 'sp, sp, #0x3c'),
        (0xa2cb4, 'mov', 'sl, r0'),
        (0xa2cb8, 'add', 'r0, sp, #0x20'),
        (0xa2cbc, 'mov', 'fp, r1'),
        (0xa2cc0, 'bl', '#0x150b5c'),
        (0xa2cc8, 'ldrh', 'r0, [r1]'),
        (0xa2ccc, 'bl', '#0x33f78'),
        (0xa2cd0, 'beq', '#0xa2dfc'),
        (0xa2cd4, 'ldr', 'r5, [pc, #0x9e8]'),
        (0xa2cdc, 'mov', 'r1, #0x1c0'),
        (0xa2ce0, 'bl', '#0x18df70'),
        (0xa2ce4, 'bl', '#0x356948'),
        (0xa2ce8, 'add', 'r0, sp, #0x20'),
        (0xa2cec, 'mov', 'r1, #7'),
        (0xa2cf0, 'bl', '#0x18df70'),
        (0xa2cf4, 'ldr', 'r0, [pc, #0x9cc]'),
        (0xa2cf8, 'bl', '#0xf09f8'),
        (0xa2cfc, 'bl', '#0x109e5c'),
        (0xa2d00, 'ldrb', 'r1, [sp, #0x25]'),
        (0xa2d04, 'ldrb', 'r0, [sp, #0x24]'),
        (0xa2d08, 'cmp', 'r1, #0xff'),
        (0xa2d0c, 'beq', '#0xa2d54'),
        (0xa2d34, 'mov', 'r2, #0x1c'),
        (0xa2d38, 'add', 'r1, sp, #0x20'),
        (0xa2d3c, 'rsb', 'r0, r7, r7, lsl #3'),
        (0xa2d40, 'add', 'r0, r5, r0, lsl #2'),
        (0xa2d44, 'bl', '#0x18dbb0'),
        (0xa2d4c, 'cmp', 'r7, #0x40'),
        (0xa2d50, 'blo', '#0xa2ce8'),
        (0xa2d58, 'mov', 'r6, #0'),
        (0xa2d60, 'rsb', 'r0, r6, r6, lsl #3'),
        (0xa2d64, 'add', 'r1, r5, r0, lsl #2'),
        (0xa2d68, 'bl', '#0xab860'),
        (0xab860, 'ldrb', 'r0, [r1, #4]'),
        (0xab864, 'and', 'r0, r0, #0xbf'),
        (0xab868, 'strb', 'r0, [r1, #4]'),
        (0xab86c, 'ldrb', 'r1, [r1, #5]'),
        (0xa2d6c, 'orr', 'r0, r0, r1, lsl #8'),
        (0xa2d70, 'bl', '#0x365d78'),
        (0x365d78, 'lsl', 'r8, r0, #0x10'),
        (0x365d7c, 'asr', 'r8, r8, #0x10'),
        (0xa2d74, 'bl', '#0xa2e00'),
        (0xa2d7c, 'bl', '#0x18dbb0'),
        (0xa2d80, 'ldr', 'r0, [pc, #-0x4a0]'),
        (0xa2d84, 'strb', 'r8, [sp, #8]'),
        (0xa2d88, 'str', 'r0, [sp, #4]'),
        (0xa2d8c, 'lsr', 'r0, r8, #8'),
        (0xa2d90, 'bl', '#0xab6f4'),
        (0xab6f4, 'strb', 'r0, [sp, #9]'),
        (0xab6f8, 'add', 'r0, sp, #4'),
        (0xa2d94, 'bl', '#0x109e5c'),
        (0xa2d98, 'bl', '#0x125dd4'),
        (0xa2da0, 'blo', '#0xa2d60'),
        (0x150b5c, 'mov', 'r4, lr'),
        (0x150b60, 'mov', 'r1, #7'),
        (0x150b64, 'bl', '#0x18df70'),
        (0xf09f8, 'str', 'r0, [sp, #0x20]'),
        (0xf09fc, 'add', 'r0, sp, #0x20'),
        (0x356948, 'mov', 'r4, #0'),
        (0x35694c, 'mov', 'r7, r4'),
        (0x33f78, 'cmp', 'r0, #1'),
        (0x109e60, 'mov', 'r4, r0'),
        (0x109e64, 'bl', '#0xaa6ec'),
        (0x109e7c, 'mov', 'r0, r4'),
        (0x109e80, 'bl', '#0x2f5b0c'),
        (0xaa6f8, 'ldrb', 'r0, [r5, #2]'),
        (0xaa700, 'subs', 'r0, r0, #5'),
        (0xaa704, 'cmpne', 'r0, #3'),
        (0xaa708, 'bne', '#0xaa718'),
        (0xaa724, 'ldrb', 'r0, [r5, #2]'),
        (0xaa728, 'subs', 'r0, r0, #2'),
        (0xaa72c, 'bls', '#0xaa740'),
    ]
    checked = [check(im, *row) for row in anchors]
    literals = {0xa2cc4: 0xc14c4bc0, 0xa2cd4: 0xc15106c4,
                0xa2cf4: 0x08030002, 0xa2d80: 0x000a0002}
    for pc, value in literals.items():
        assert im.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert 0x1c0*4 == 64*0x1c
    assert 0x08030002.to_bytes(4, 'little') == bytes.fromhex('02000308')
    assert 0x000a0002.to_bytes(4, 'little') == bytes.fromhex('02000a00')
    matches = [b for b in range(256) if (b & 0xbf) == 0x80]
    assert matches == [0x80, 0xc0]
    for low in matches:
        value = ((0x54 << 8) | (low & 0xbf)) & 0xffff
        assert value == 0x5480
        packet = (0x000a0002).to_bytes(4, 'little') + value.to_bytes(2, 'little')
        assert packet[2:6] == bytes.fromhex('0a008054')
    # The 0x8054 callback argument is byte-swapped from the packet's 80 54.
    assert (0x80 << 8) | 0x54 == 0x8054
    callers = im.branch_candidates([0xa2cac])['0x000a2cac']
    assert len(callers) == 19

    result = dict(
        scope='One dynamic wrapper call at 0xa2d94: exact byte condition in its copied record; no proof the first wrapper produces those bytes in runtime.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        literal_expectations={f'0x{pc:08x}':f'0x{value:08x}' for pc,value in literals.items()},
        parent_direct_call_candidates=callers,
        record_stride=0x1c,
        maximum_records=64,
        record_buffer_base='0xc15106c4',
        required_input_record_byte4=[0x80,0xc0],
        required_input_record_byte5=0x54,
        output_packet_prefix='02 00 0a 00 80 54',
        if_first_wrapper_leaves_other_bytes_zero='02 00 0a 00 00 00',
        windows={
            'parent_gate_and_zero': im.disasm(0xa2cac,0xa2d00),
            'first_wrapper_and_record_copy': im.disasm(0xa2d00,0xa2d58),
            'second_wrapper_record_source': im.disasm(0xa2d5c,0xa2da4),
            'helpers': im.disasm(0x150b5c,0x150b6c)
                       + im.disasm(0xf09f8,0xf0a04)
                       + im.disasm(0xab860,0xab874)
                       + im.disasm(0xab6f4,0xab700)
                       + im.disasm(0x365d78,0x365d84),
            'wrapper_direct_source_flow': im.disasm(0x109e5c,0x109e94)
                                          + im.disasm(0xaa6ec,0xaa760),
        },
        limitations=[
            'The first 0x109e5c call has nested helpers and possible global/stack aliases; it is not proved to leave the queried stack record zero.',
            'The 19 encoded direct caller candidates of a2cac do not establish runtime reachability or HTTP/BLE/button origin.',
            'The second wrapper can itself reject or fail to enqueue the exact packet; FIFO/GUI/manager/BLE guards remain separate.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('a2d94 can form the 8054 packet only from record byte4 in {80,c0}, byte5=54; runtime source open')


if __name__ == '__main__':
    main()
