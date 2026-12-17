#!/usr/bin/env python3
"""Read-only proof of the bounded computed jump in raw callback 0x6eccc."""
import json
from pathlib import Path

from trusted_image import Image


OUT = Path('evidence/p2-gui-callback-jump-v2.json')
if OUT.exists():
    raise SystemExit('refusing to overwrite evidence')

im = Image()  # SHA-256 verification of canonical sections
expected = {
    0x6ed80: '6fffffeb',   # bl 0x6eb44
    0x6eb94: '08049fe5',   # ldr r0, =0x52f38a
    0x6eb9c: 'fa1c02eb',   # bl 0xf5f8c
    0x6eba0: 'ef7e04eb',   # bl 0x18e764
    0x6eba4: 'fc139fe5',   # ldr r1, =0x6ebb0
    0x6ebac: '00f0a0e1',   # mov pc,r0
    0xf5f8c: '120080e2',   # add r0,#0x12
    0xf5f90: '0810a0e3',   # mov r1,#8
    0x18e77c: '0340d0e7',  # ldrb key
    0x18e78c: '8310a001',  # lsleq offset-index
    0x18e798: 'b000d001',  # ldrheq target displacement
    0x18e7ac: 'b20050e1',  # default displacement
    0x18df34: '10581be9',  # epilogue; r0 preserved
    0x18df38: 'a4d0f9ea',  # branch to final return
    0x21d0: '0cd0a0e1',    # restore sp
    0x21d4: '1eff2fe1',    # bx lr
}
checks = []
for addr, value in expected.items():
    row = im.disasm(addr, addr + 4)[0]
    assert row['bytes_hex'] == value, (hex(addr), row['bytes_hex'], value)
    checks.append(row)

key_base = im.u32(0x6eb94 + 8 + 0x408) + 0x12
assert key_base == 0x52f39c
length = 8
target_base = im.u32(0x6eba4 + 8 + 0x3fc)
assert target_base == 0x6ebb0

entries = []
for index in range(length):
    key_addr = key_base + index
    offset_addr = key_base - (2 * index + 4)
    offset = int.from_bytes(im.read(offset_addr, 2), 'little')
    target = target_base + offset
    assert target in {0x6ebb0, 0x6ebb8, 0x6ebc0, 0x6ebc8, 0x6ebd0, 0x6ebd8}
    entries.append(dict(index=index, key=im.read(key_addr, 1)[0],
                        key_vma=f'0x{key_addr:08x}', offset_vma=f'0x{offset_addr:08x}',
                        offset=offset, target=f'0x{target:08x}'))
assert [x['key'] for x in entries] == [2, 6, 12, 15, 16, 20, 30, 32]
assert [x['offset'] for x in entries] == [24, 0, 40, 32, 40, 32, 8, 16]
default_offset = int.from_bytes(im.read(key_base - 2, 2), 'little')
assert default_offset == 44 and target_base + default_offset == 0x6ebdc

out = dict(canonical_manifest=str(im.directory/'MANIFEST.json'), checks=checks,
           table_span=im.span(0x52f38a, 0x52f3a4 - 0x52f38a),
           lookup=im.disasm(0x18e764, 0x18e7b4),
           lookup_return=im.disasm(0x18df34, 0x18df3c) + im.disasm(0x21d0, 0x21d8),
           caller=im.disasm(0x6eb94, 0x6ebe0), entries=entries,
           default_target='0x0006ebdc',
           conclusion='computed jump targets only local case blocks; later callee effects unproven')
OUT.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n')
print('verified', len(checks), 'anchors;', len(entries), 'keys; default 0x6ebdc')
