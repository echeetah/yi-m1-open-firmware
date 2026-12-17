#!/usr/bin/env python3
"""Read-only proof of the staged UUID table reaching GATT attribute construction."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x28198: ('ldr', 'r0, [pc, #-0x74]'),
    0x2819c: ('mov', 'r2, #0x20'),
    0x27b94: ('ldr', 'r0, [pc, #0x590]'),
    0x27b98: ('bl', '#0x27a18'),
    0x27a84: ('ldr', 'r1, [r6, #0x1c]'),
    0x27a88: ('rsb', 'r0, r4, r4, lsl #3'),
    0x27a8c: ('add', 'r1, r1, r0, lsl #2'),
    0x27a90: ('ldr', 'r0, [r1, #0x14]'),
    0x27a98: ('ldrsb', 'r2, [r1, #0x10]'),
    0x27a9c: ('ldr', 'r0, [r1, #0x18]'),
    0x27ab8: ('bl', '#0x19b5b0'),
    0x19b568: ('ldrh', 'r3, [r7, #0x18]'),
    0x19b57c: ('bl', '#0x19cab8'),
    0x19b5bc: ('ldrb', 'sl, [r6, #0x18]'),
    0x19b638: ('add', 'r1, r6, #8'),
    0x19b648: ('strb', 'r0, [r4]'),
    0x19b650: ('strb', 'r0, [r4, #0x11]'),
    0x19b65c: ('strh', 'r0, [r4, #0x12]'),
    0x19b668: ('bl', '#0x19cb5c'),
    0x19cbbc: ('bl', '#0x1f25bc'),
    0x1f2648: ('add', 'r2, r4, #1'),
    0x1f264c: ('ldrb', 'r1, [r4]'),
    0x1f2654: ('bl', '#0x1f18f8'),
    0x1f26c4: ('add', 'r2, sp, #0x238'),
    0x1f26d0: ('bl', '#0x1d9ba8'),
    0x1f2744: ('strb', 'r0, [sp, #0x2c]'),
    0x1f275c: ('bl', '#0x1d9e8c'),
    0x1d9f40: ('strb', 'r0, [r5, #3]'),
    0x1f2764: ('strh', 'r6, [r4, #0x20]'),
    0x1f2880: ('bl', '#0x1f1a50'),
    0x1f28b0: ('add', 'r1, r4, #0x14'),
    0x1f28b8: ('bl', '#0x1f09a8'),
    0x1f19e0: ('ldrh', 'r6, [r6, #0xc]'),
    0x1f19e4: ('cmp', 'r6, r2'),
    0x1f1a1c: ('ldrne', 'r6, [ip]'),
    0x1f1a20: ('subne', 'r0, r6, #0x14'),
    0x1f1f98: ('ldrh', 'r2, [r5, #0x20]'),
    0x1f1fa4: ('bl', '#0x1f19b8'),
    0x1f1fcc: ('ldr', 'r0, [sp, #0xc]'),
    0x1f2000: ('ldr', 'r1, [pc, #0x3a8]'),
    0x1dd860: ('ldrb', 'r1, [r4, #3]'),
    0x1dda94: ('bl', '#0x1dde74'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x27b94, 0x27b98)[0]['literal']['u32'] == '0xc1413b54'
    assert im.disasm(0x28198, 0x2819c)[0]['literal']['u32'] == '0xc1413b54'
    assert im.disasm(0x163c48, 0x163c4c)[0]['literal']['u32'] == '0xc09c3828'
    assert im.disasm(0x1f2000, 0x1f2004)[0]['literal']['u32'] == '0x00002304'
    entries = []
    for index in range(12):
        addr = 0xc09c3828 + index * 0x1c
        raw = im.read(addr, 0x1c)
        length, properties, limit = struct.unpack_from('<III', raw, 0x10)
        assert length == 0x10
        entries.append(dict(index=index, vma=f'0x{addr:08x}', uuid_bytes_hex=raw[:16].hex(),
                            length=length, properties=properties, limit=limit,
                            span=im.span(addr, 0x1c)))
    assert entries[0]['uuid_bytes_hex'].endswith('a06d1041')
    assert entries[0]['properties'] == 8 and entries[0]['limit'] == 0x14
    result = dict(
        scope='Conditional static UUID staging to value-handle registration and zero-flag 0x2304 branch; runtime handle, external write and GUI gates unmeasured',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        entries=entries,
        windows={
            'producer_and_staging': im.disasm(0x163c38, 0x163c5c)+im.disasm(0x28188, 0x281a8),
            'staging_consumer': im.disasm(0x27b54, 0x27b9c),
            'table_iterator': im.disasm(0x27a18, 0x27ad8),
            'uuid_wrapper': im.disasm(0x19b5b0, 0x19b674)+im.disasm(0x19cb5c, 0x19cbd8),
            'attribute_builder': im.disasm(0x1f25bc, 0x1f276c)+im.disasm(0x1f2850, 0x1f28fc),
            'value_handle_lookup': im.disasm(0x1f19b8, 0x1f1a50)+im.disasm(0x1f1f70, 0x1f201c),
            'selector_writer': im.disasm(0x1d9e8c, 0x1d9f00)+im.disasm(0x1d9f18, 0x1d9f5c),
            'selector_reader': im.disasm(0x1dd838, 0x1dd880)+im.disasm(0x1dda58, 0x1dda9c),
        },
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(anchors)} opcodes, 12 stored entries and 3 exact literals')


if __name__ == '__main__':
    main()
