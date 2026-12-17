#!/usr/bin/env python3
"""SHA-checked, read-only A32 audit of the USB identity gate and saved stages."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


EXPECTED = {
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0xb3f04: ('ldr', 'r2, [pc, #0x7c]'),
    0xb4d1c: ('cmp', 'r0, #4'),
    0xb4d20: ('ldrhi', 'r0, [pc, #0x78]'),
    0xb4d28: ('add', 'r1, pc, #4'),
    0xb4d2c: ('ldrb', 'r1, [r1, r0]'),
    0xb4d30: ('add', 'pc, pc, r1, lsl #2'),
    0xb4d3c: ('b', '#0x55a8'),
    0xb4d40: ('b', '#0xf880'),
    0xb4d44: ('b', '#0xf880'),
    0xb4d48: ('b', '#0x55a8'),
    0x55a8: ('mov', 'r0, #1'),
    0xf880: ('mov', 'r0, #0'),
    0xb467c: ('cmp', 'r0, #4'),
    0xb4694: ('addhi', 'r0, pc, #0x264'),
    0xb469c: ('add', 'r1, pc, #4'),
    0xb46a0: ('ldrb', 'r1, [r1, r0]'),
    0xb46a4: ('add', 'pc, pc, r1, lsl #2'),
    0xb46b0: ('b', '#0x1275b0'),
    0xb46b4: ('b', '#0x1275c0'),
    0xb46b8: ('b', '#0x1275c8'),
    0xb46bc: ('b', '#0x1275b8'),
    0xc1950: ('ldr', 'r4, [pc, #0x304]'),
    0xc1970: ('ldr', 'r1, [r4]'),
    0xc1978: ('moveq', 'r1, #0'),
    0xc197c: ('beq', '#0xc19a4'),
    0xc1984: ('beq', '#0xc19d4'),
    0xc198c: ('moveq', 'r1, #3'),
    0xc1990: ('beq', '#0xc19a4'),
    0xc19a4: ('mov', 'r0, #5'),
    0xc19a8: ('bl', '#0x150e38'),
    0xc19ac: ('bl', '#0xb3f04'),
    0xc19cc: ('mov', 'r0, #4'),
    0xc19d4: ('mov', 'r5, #5'),
    0xc19d8: ('str', 'r5, [r4]'),
    0xc19dc: ('bl', '#0xfa78'),
    0xc19e0: ('bl', '#0xb3f04'),
    0xc19f8: ('mov', 'r0, r5'),
    0xc19fc: ('bl', '#0xb4cf0'),
    0x150e38: ('str', 'r0, [r4]'),
    0x150e3c: ('mov', 'r0, #1'),
    0xfa78: ('mov', 'r1, #2'),
    0xfa7c: ('mov', 'r0, #1'),
    0x35566c: ('mov', 'r1, #6'),
    0x355670: ('mov', 'r0, #1'),
    0x355660: ('mov', 'r1, #7'),
    0x355664: ('mov', 'r0, #0'),
    0x34ed78: ('mov', 'r4, #0'),
    0x34ed7c: ('mov', 'r0, r4'),
    0x3ff6b8: ('mov', 'r4, r0'),
    0x3ff6bc: ('mov', 'r0, #0'),
    0x2b0cc: ('bl', '#0x355660'),
    0xb19d0: ('bl', '#0x355660'),
    0xb1ce0: ('bl', '#0x355660'),
    0xb33a8: ('bl', '#0x34ed78'),
    0xb3658: ('bl', '#0x3ff6b8'),
    0xb3668: ('bl', '#0x355660'),
    0xc1a24: ('bl', '#0x355660'),
    0xc1a9c: ('bl', '#0x3ff6b8'),
    0xc1adc: ('bl', '#0x3ff6b8'),
    0xc1b40: ('bl', '#0x3ff6b8'),
    0xc1ce4: ('bl', '#0x355660'),
    0x1098f8: ('bl', '#0x355660'),
    0xb1cf0: ('bl', '#0x35566c'),
    0xb1cf4: ('bl', '#0xb3f04'),
    0xb1d4c: ('bl', '#0x35566c'),
    0xb1d50: ('bl', '#0xb3f04'),
    0x3fd7d8: ('mov', 'r1, #4'),
    0x3fd7dc: ('mov', 'r0, #1'),
    0x3fd7e0: ('bl', '#0xb3f04'),
}

CALLER_COUNTS = {'read_only': 12, 'set_0_or_3': 1,
                 'set_2': 1, 'set_4': 1, 'set_6': 2}


def scan_stage(container, stage):
    blob = container[stage['body_offset']:stage['end_offset']]
    assert len(blob) == stage['declared_length']
    assert sha(blob) == stage['sha256']
    patterns = {
        'identity_gate_address_le': bytes.fromhex('bc4b9bc0'),
        'control_selector_address_le': bytes.fromhex('14529bc0'),
        'asdk_ascii': b'ASDK00',
        'yi_m1_ascii': b'YI-M1',
        'vid_pid_asdk_le': bytes.fromhex('bd2d2e01'),
        'vid_pid_normal_le': bytes.fromhex('bd2d0100'),
    }
    hits = {}
    for name, pattern in patterns.items():
        offsets, start = [], 0
        while (pos := blob.find(pattern, start)) >= 0:
            offsets.append(f'0x{pos:08x}')
            start = pos + 1
        hits[name] = offsets
    return {'length': len(blob), 'sha256': stage['sha256'], 'pattern_offsets': hits}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = {}
    for address, wanted in EXPECTED.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(address), row, wanted)
        rows[f'0x{address:08x}'] = row
    assert rows['0x000b3f04']['literal']['u32'] == '0xc09b4bbc'
    assert rows['0x000c1950']['literal']['u32'] == '0xc09b5214'
    assert rows['0x000b4d20']['literal']['u32'] == '0x0000012e'
    assert 0xb4694 + 8 + 0x264 == 0xb4900
    assert im.u32(0xc09b4bbc) == 6
    assert im.u32(0xc09b5214) == 5
    assert im.read(0xb4900, 7) == b'ASDK00\0'
    assert im.read(0xb4d34, 5) == im.read(0xb46a8, 5) == bytes([1, 4, 2, 4, 3])
    assert im.read(0x150e38, 12).hex() == '000084e50100a0e30ef0a0e1'
    assert im.read(0xfa78, 12).hex() == '0210a0e30100a0e30ef0a0e1'
    assert im.string(0x619c51) == im.string(0x619c57) == 'YI-M1'
    assert im.read(0x619c5d, 1) == im.read(0x619c5e, 1) == b'\0'
    pid_targets = [0xb4d38 + im.read(0xb4d34+i, 1)[0]*4 for i in range(5)]
    model_targets = [0xb46ac + im.read(0xb46a8+i, 1)[0]*4 for i in range(5)]
    assert pid_targets == [0xb4d3c, 0xb4d48, 0xb4d40, 0xb4d48, 0xb4d44]
    assert model_targets == [0xb46b0, 0xb46bc, 0xb46b4, 0xb46bc, 0xb46b8]
    model_pointer_targets = [int(im.disasm(a,a+4)[0]['literal']['u32'], 16)
                             for a in (0x1275b0, 0x1275b8, 0x1275c0, 0x1275c8)]
    assert model_pointer_targets == [0x619c51, 0x619c57, 0x619c5d, 0x619c5e]
    gate_map = [
        {'gate': 0, 'pid': '0x0001', 'product': 'YI-M1'},
        {'gate': 1, 'pid': '0x0001', 'product': 'YI-M1'},
        {'gate': 2, 'pid': '0x0000', 'product': ''},
        {'gate': 3, 'pid': '0x0001', 'product': 'YI-M1'},
        {'gate': 4, 'pid': '0x0000', 'product': ''},
        {'gate': '5..0xffffffff (unsigned)', 'pid': '0x012e', 'product': 'ASDK00'},
    ]
    callers = im.branch_candidates([0xb3f04])['0x000b3f04']
    writer_addresses = {0xc19ac, 0xc19e0, 0x3fd7e0, 0xb1cf4, 0xb1d50}
    got = {int(c['vma'], 16) for c in callers}
    assert len(callers) == 17 and writer_addresses <= got
    assert len(got - writer_addresses) == CALLER_COUNTS['read_only']
    root = Path(__file__).resolve().parents[2]
    manifest = json.loads((root/'open-firmware/evidence/sections/factory_manifest.json').read_text())
    container = (root/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin').read_bytes()
    assert len(container) == manifest['source']['size']
    assert sha(container) == manifest['source']['sha256']
    stages = {x['section_id']: scan_stage(container, x) for x in manifest['container']
              if x['section_id'] in ('IPL', 'ND1')}
    assert set(stages) == {'IPL', 'ND1'}
    evidence = {
        'scope': 'offline static; direct A32 gate graph and raw saved stage patterns only',
        'image_manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'asserted_instruction_count': len(EXPECTED),
        'anchors': rows,
        'spans': [im.span(a,n) for a,n in [(0xc09b4bbc,4),(0xc09b5214,4),
                                          (0xb4d34,5),(0xb46a8,5),(0xb4900,7)]],
        'gate_identity_map': gate_map,
        'pid_jump_targets': [f'0x{x:08x}' for x in pid_targets],
        'model_jump_targets': [f'0x{x:08x}' for x in model_targets],
        'model_pointer_targets': [f'0x{x:08x}' for x in model_pointer_targets],
        'direct_b3f04_callers': callers,
        'direct_setter_classification': {
            'set_0_or_3': ['0x000c19ac'], 'set_2': ['0x000c19e0'],
            'set_4': ['0x003fd7e0'], 'set_6': ['0x000b1cf4','0x000b1d50'],
            'read_only': [f'0x{x:08x}' for x in sorted(got-writer_addresses)],
        },
        'container_sha256': manifest['source']['sha256'],
        'saved_stages': stages,
        'limits': [
            'No runtime value or executed writer is measured on the camera.',
            'Direct A32 caller census excludes indirect/alias/ROM writes.',
            'Raw-pattern absence in IPL/ND1 excludes neither computed addresses nor compressed code.',
            'Identity map alone does not establish USB backend or PTP reachability.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(EXPECTED),
                      'callers': len(callers), 'stages': {k:v['pattern_offsets'] for k,v in stages.items()}}))


if __name__ == '__main__':
    main()
