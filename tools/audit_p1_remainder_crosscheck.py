#!/usr/bin/env python3
"""Small read-only crosscheck of priority-1 updater/PTBL/format boundaries."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, OPEN, ROOT, sha


if len(sys.argv) != 2:
    raise SystemExit('usage: audit_p1_remainder_crosscheck.py OUTPUT.json')
output = Path(sys.argv[1])
if output.exists():
    raise FileExistsError(output)

im = Image()  # Verifies the canonical section lengths and SHA-256 digests.
checks = [
    (0x10ff8c, 'bl', '#0x10f940'),
    (0x110008, 'bl', '#0x10f838'),
    (0x10f7a8, 'bl', '#0x110490'),
    (0x235c24, 'bl', '#0x9c00'),
    (0x9608, 'bl', '#0x8360'),
    (0x8370, 'bl', '#0xae70'),
    (0xa7e4, 'bl', '#0x6c5c'),
    (0x6cbc, 'mov', 'r0, #0x60'),
    (0x6ccc, 'strh', 'r0, [r4, #0x10]'),
    (0x235900, 'ldr', 'r4, [pc, #0x528]'),
    (0x235904, 'mov', 'r3, r4'),
    (0x235908, 'mov', 'r2, #2'),
    (0x23590c, 'mov', 'r1, #0'),
    (0x235910, 'bl', '#0x9c00'),
    (0x23592c, 'bl', '#0x23496c'),
    (0x9c14, 'movne', 'r0, #0x20'),
    (0x9c18, 'moveq', 'r0, #0x30'),
    (0x1549cc, 'ldr', 'ip, [pc, #0xdc]'),
    (0x1549dc, 'bl', '#0x24c6c'),
    (0x1549fc, 'b', '#0x1549d0'),
    (0x10fc14, 'bl', '#0x10f250'),
    (0x10fc44, 'bl', '#0x10f250'),
]
rows = []
for pc, mnemonic, operands in checks:
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
    rows.append(row)

literals = {
    0x6f00: 0x21801000,
    0x235e30: 0xc1574840,
    0x154ab0: 0x6b82e4,
    0x154ab8: 0x6b82f2,
}
literal_rows = []
for pc, value in literals.items():
    assert im.u32(pc) == value, hex(pc)
    literal_rows.append(dict(**im.span(pc, 4), value=f'0x{value:08x}'))

names = {
    0x6b82e4: b'\\FIRMWARE.BIN',
    0x6b82f2: b'\\LENS_FW.lin',
}
name_rows = []
for pc, name in names.items():
    raw = im.read(pc, len(name) + 1)
    assert raw == name + b'\0', (hex(pc), raw)
    name_rows.append(dict(**im.span(pc, len(raw)), decoded=name.decode('ascii')))

ipl_path = ROOT / 'agent-tasks/work/unpack_original/firmware.bin.2.IPL'
ipl = ipl_path.read_bytes()
assert len(ipl) == 0x20000
assert sha(ipl) == '3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4'
assert all(ipl[:0x1000] == ipl[i:i+0x1000] for i in (0x1000, 0x2000, 0x3000))

record = {
    'status': 'pass',
    'kind': 'host_static_byte_crosscheck_no_target_execution',
    'source_firmware_sha256': im.manifest['container_sha256'],
    'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
    'source_ipl_sha256': sha(ipl),
    'instruction_checks': rows,
    'literal_checks': literal_rows,
    'name_checks': name_rows,
    'ipl': {'size': len(ipl), 'first_four_4k_blocks_equal': True},
    'scope_limits': [
        'A conditional route to 0x6ccc is checked, not its runtime feasibility or firstness.',
        'The PTBL read arguments are checked, not the physical NAND page or bytes read.',
        'Two named file-task strings and a decoder branch do not establish a second accepted main firmware format.',
        'No BootROM code or runtime observation is present in these inputs.',
    ],
}
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({'status': record['status'], 'instruction_checks': len(rows),
                  'literal_checks': len(literal_rows), 'name_checks': len(name_rows)}))
