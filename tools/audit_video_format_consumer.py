#!/usr/bin/env python3
"""Bounded static audit of the RCVideoFormatSet enum consumer."""
import hashlib
import json
from pathlib import Path

from trusted_image import Image

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'evidence/video-format-consumer-v1.json'
BASE, STEP = 0xc09c1d00, 0x148

ANCHORS = {
    0x154c50: '4c9b0aeb', 0x154c54: '64309fe5', 0x154c58: '521fa0e3',
    0x154c5c: '903126e0', 0x154c60: '001096e5', 0x154c64: '020051e1',
    0x154c68: '0300000a', 0x154c6c: '1a64fbeb', 0x154c70: 'f7ffffba',
    0x154cc4: '040186e0', 0x154cc8: '08a090e5',
    0x154d04: '040096e5', 0x154d08: '000054e1',
    0x2dcdc: '010080e2', 0x2dce0: '0f0050e3',
    0x156430: '590100eb', 0x156434: '0a005203',
    0x15643c: 'dc109fe5', 0x156440: '050080e0',
    0x156444: '1de700eb', 0x156448: '000050e3',
    0x15646c: '0e20a0e3', 0x156470: 'f3f9ffeb',
    0x156474: 'a8109fe5', 0x156478: '2520a0e3',
    0x15647c: '4f0100eb', 0x1569c0: '000081e5',
    0x1569c4: '000050e3', 0x1569c8: '0200a0a1',
    0x1569cc: '030087a8',
    0x18e764: '0dc0a0e1', 0x18e774: '0c3081e0',
    0x18e77c: '0340d0e7', 0x18e780: '040052e1',
    0x18e788: '0310a031', 0x18e794: '01004000',
    0x18e798: 'b000d001',
    0x86ca8: '10402de9', 0x86cb0: 'f0089fe5',
    0x86cb4: '0420a0e1', 0x86cb8: '79a309eb',
    0x86cbc: 'a81e04eb', 0x86cc0: 'e4189fe5',
    0x86cc4: '010080e0', 0x86cc8: '00f0a0e1',
    0x86cf4: 'f000a0e3', 0x86cfc: '5a0fa0e3',
    0x86d04: '1e0ea0e3', 0x86d0c: '1e00a0e3',
    0x86d88: '04631fe5', 0x86d90: 'd800d6e1',
    0x86d94: 'c3ffffeb',
}


def main():
    if OUT.exists():
        raise SystemExit('refusing to overwrite evidence')
    image = Image()
    records = []
    for i in range(15):
        a = BASE + STEP*i
        assert image.u32(a) == i
        count = image.u32(a+4)
        assert 0 < count <= 78, (i, count)
        records.append({'id': i, 'vma': f'0x{a:08x}', 'count': count})
    fmt = BASE + STEP*14
    assert fmt == 0xc09c2ef0 and image.u32(fmt+4) == 13
    names = [image.string(image.u32(fmt+8+i*4)) for i in range(13)]
    assert names == ['4K_30', '4K_24', '1920_24', '2880_24', '2K_30',
                     'FHD_60', 'FHD_30', 'FHD_24', '720P_60', '720P_30',
                     '720P_24', 'VGA_240', '4K_30_LOW']
    assert image.u32(0x6b87ec) == 0x6b866c
    assert image.string(0x6b866c) == 'RCVideoFormatSet'
    assert image.u32(0x6b87f0) == 0x15641c
    assert image.u32(0x156520) == 0x6b8416
    assert image.string(0x6b8416) == 'Resolution'
    assert image.u32(0x156524) == 0xc1514b9c
    assert image.u32(0x154cc0) == BASE
    rows = {}
    for pc, opcode in sorted(ANCHORS.items()):
        row = image.disasm(pc, pc+4)[0]
        assert row['bytes_hex'] == opcode, hex(pc)
        rows[f'0x{pc:08x}'] = {'opcode': opcode, 'insn': row['mnemonic']+' '+row['operands']}
    assert len(rows) == len(ANCHORS) == 52
    callers = image.branch_candidates([0x154c44, 0x86ca8])
    enum_calls = [int(x['vma'], 16) for x in callers['0x00154c44']]
    assert len(enum_calls) == 14 and 0x156470 in enum_calls
    rate_calls = [int(x['vma'], 16) for x in callers['0x00086ca8']]
    assert len(rate_calls) == 9 and 0x86d94 in rate_calls
    keys = list(image.read(0x52f924, 10))
    assert keys == [0, 2, 3, 9, 10, 13, 16, 22, 23, 24]
    offsets = [int.from_bytes(image.read(0x52f924-(2*i+4), 2), 'little') for i in range(10)]
    assert offsets == [12, 24, 16, 32, 40, 48, 56, 0, 0, 0]
    default = int.from_bytes(image.read(0x52f922, 2), 'little')
    assert default == 64
    result = {
        'scope': 'saved trusted bytes; static enum consumer and separate numeric lookup; no camera or firmware execution',
        'manifest_sha256': hashlib.sha256((image.directory/'MANIFEST.json').read_bytes()).hexdigest(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'enum_records': records, 'video_names': names,
        'command_pair': {'name_pointer_vma': '0x006b87ec', 'name': 'RCVideoFormatSet',
                         'handler_pointer_vma': '0x006b87f0', 'handler': '0x0015641c'},
        'resolution_string': '0x006b8416',
        'parsed_index_ram': '0xc1514b9c', 'success_record_type': '0x25',
        'enum_helper_direct_callers': [f'0x{x:08x}' for x in enum_calls],
        'numeric_helper_direct_callers': [f'0x{x:08x}' for x in rate_calls],
        'numeric_lookup': {'keys': keys, 'jump_offsets': offsets, 'default_offset': default,
                           'base_vma': '0x0052f924', 'input_example': '[0xc140116c+8] at 0x86d90'},
        'anchors': rows,
        'unproved_bridge': 'No transfer from parsed enum index at c1514b9c to numeric helper input c1401174 or sensor/encoder demonstrated here.',
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'verified {len(rows)} opcodes, 15 records, 13 format names, 14 enum-helper callers')


if __name__ == '__main__':
    main()
