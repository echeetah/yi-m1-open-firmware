#!/usr/bin/env python3
"""Verify explicit stack packets with dispatcher index a0 and non-8054 payloads."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


GROUPS = [
    # call, word-load, word-store, halfword setter, halfword store,
    # pointer setter, expected halfword; an optional branch source uses
    # the same call with a different stack slot.
    (0xa57b4, 0xa57a0, 0xa57a4, 0xa57a8, 0xa57ac, 0xa57b0, 0x4100, 0xd0),
    (0xa61e0, 0xa61c8, 0xa61cc, 0xa61d0, 0xa61d8, 0xa61dc, 0x4100, 0x130),
    (0xa6254, 0xa623c, 0xa6240, 0xa6244, 0xa624c, 0xa6250, 0x2880, 0x114),
    (0xa663c, 0xa6628, 0xa662c, 0xa6630, 0xa6634, 0xa6638, 0x0482, 0x6c),
    (0xa6798, 0xa6784, 0xa6788, 0xa678c, 0xa6790, 0xa6794, 0x2280, 0x18),
    (0xa7688, 0xa7634, 0xa7638, 0xa763c, 0xa7640, 0xa7644, 0x4200, 0xac),
    (0xa7688, 0xa7674, 0xa7678, 0xa767c, 0xa7680, 0xa7684, 0x4200, 0x90),
    (0xa88ec, 0xa88d8, 0xa88dc, 0xa88e0, 0xa88e4, 0xa88e8, 0x0180, 0x14),
]


def check(image, address, mnemonic, operands):
    row = image.disasm(address, address + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
    return row


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    records = []
    for call, ld, st, setter, st_half, ptr, value, base in GROUPS:
        anchors = []
        loaded = image.disasm(ld, ld + 4)[0]
        assert loaded['mnemonic'] == 'ldr' and loaded['operands'].startswith('r0, [pc, ')
        assert loaded['literal']['u32'] == '0x000a0002'
        anchors.append(loaded)
        anchors.append(check(image, st, 'str', f'r0, [sp, #0x{base:x}]'))
        set_row = image.disasm(setter, setter + 4)[0]
        if set_row['mnemonic'] == 'mov':
            assert set_row['operands'] == f'r0, #0x{value:x}'
        else:
            assert set_row['mnemonic'] == 'ldr' and set_row['operands'].startswith('r0, [pc, ')
            assert set_row['literal']['u32'] == f'0x{value:08x}'
        anchors.append(set_row)
        if base == 0x130 or base == 0x114:
            anchors.append(check(image, st_half - 4, 'add', f'r1, sp, #0x{base+4:x}'))
            anchors.append(check(image, st_half, 'strh', 'r0, [r1]'))
        else:
            anchors.append(check(image, st_half, 'strh', f'r0, [sp, #0x{base+4:x}]'))
        anchors.append(check(image, ptr, 'add', f'r0, sp, #0x{base:x}'))
        if ptr + 4 == call:
            anchors.append(check(image, call, 'bl', '#0x109e5c'))
        else:
            anchors.append(check(image, ptr + 4, 'b', '#0xa7688'))
            anchors.append(check(image, call, 'bl', '#0x109e5c'))
        packet = (0x000a0002).to_bytes(4, 'little') + value.to_bytes(2, 'little')
        assert packet[2:4] == b'\x0a\x00'
        assert packet[4:6] != b'\x80\x54'
        # 0x2f976c passes the two payload bytes in network order:
        # (input[4] << 8) | input[5], not as a little-endian halfword.
        argument = (packet[4] << 8) | packet[5]
        assert argument != 0x8054
        records.append({'call': f'0x{call:08x}', 'source_base': f'sp+0x{base:x}',
                        'source_first_six_bytes': packet.hex(),
                        'source_plus_4_plus_5': packet[4:6].hex(),
                        'dispatcher_index': '0xa0', 'argument_if_forwarded': f'0x{argument:04x}',
                        'anchors': anchors})
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({
        'scope': 'Eight explicit stack-packet paths to wrapper 0x109e5c using template 0x000a0002, including the branch to shared call 0xa7688. Local stores/branch only; helper aliases, reachability, runtime delivery, and remaining callers excluded.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'records': records,
    }, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(records)} explicit index-a0 stack sources; none has argument 0x8054')


if __name__ == '__main__':
    main()
