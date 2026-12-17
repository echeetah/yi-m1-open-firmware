#!/usr/bin/env python3
"""Bounded scan for simple shadow-address encodings in saved IPL/ND1."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_IMM


ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT / 'open-firmware'
SOURCE = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
MANIFEST = OPEN / 'evidence/sections/factory_manifest.json'


def occurrences(blob, needle):
    found = []
    offset = 0
    while True:
        offset = blob.find(needle, offset)
        if offset < 0:
            return found
        found.append(offset)
        offset += 1


def decode_candidates(blob, start, end, step, mode):
    md = Cs(CS_ARCH_ARM, mode)
    md.detail = True
    movt = []
    round_immediate = []
    for offset in range(start, end - 3, step):
        ins = next(md.disasm(blob[offset:offset+4], offset, 1), None)
        if ins is None:
            continue
        immediates = [op.imm & 0xffffffff for op in ins.operands if op.type == ARM_OP_IMM]
        row = {'raw_offset': f'0x{offset:08x}', 'bytes_hex': ins.bytes.hex(),
               'mnemonic': ins.mnemonic, 'operands': ins.op_str}
        if ins.mnemonic.startswith('movt'):
            row['immediates'] = [hex(x) for x in immediates]
            movt.append(row)
        if 0x60000000 in immediates:
            round_immediate.append(row)
    return movt, round_immediate


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to overwrite evidence')
    manifest = json.loads(MANIFEST.read_text())
    raw = SOURCE.read_bytes()
    assert len(raw) == manifest['source']['size']
    assert hashlib.sha256(raw).hexdigest() == manifest['source']['sha256']
    blobs = {}
    sections = {}
    for name in ('IPL', 'ND1'):
        entry = next(x for x in manifest['container'] if x['section_id'] == name)
        blob = raw[entry['body_offset']:entry['end_offset']]
        assert len(blob) == entry['declared_length']
        assert hashlib.sha256(blob).hexdigest() == entry['sha256']
        blobs[name] = blob
        sections[name] = {'sha256': entry['sha256'], 'length': len(blob), 'raw_exact_hits': {}}
        for address in (0x5ffe0000, 0x5ffe01cc):
            hits = occurrences(blob, struct.pack('<I', address))
            assert hits == []
            sections[name]['raw_exact_hits'][hex(address)] = hits
    assert struct.unpack_from('<I', blobs['IPL'], 0x78)[0] == 0x23000000
    assert struct.unpack_from('<I', blobs['ND1'], 0)[0] == 0x99993031
    windows = {
        'loaded_main_arm': (0x4000, 0x11800, 4, CS_MODE_ARM),
        'loaded_main_thumb_overapproximation': (0x4000, 0x11800, 2, CS_MODE_THUMB),
        'boot_copy_thumb_overapproximation': (0, 0x1000, 2, CS_MODE_THUMB),
    }
    decoded = {}
    for name, (start, end, step, mode) in windows.items():
        movt, round_immediate = decode_candidates(blobs['IPL'], start, end, step, mode)
        high = [x for x in movt if any(v in ('0x5ffe', '0x5fff', '0x6000') for v in x['immediates'])]
        assert high == []
        if name == 'loaded_main_arm':
            assert [(x['raw_offset'], x['mnemonic'], x['operands']) for x in round_immediate] == [
                ('0x000073fc', 'orr', 'r1, r1, #0x60000000'),
                ('0x0000740c', 'bic', 'r1, r1, #0x60000000'),
                ('0x0000741c', 'orr', 'r1, r1, #0x60000000'),
            ]
        else:
            assert round_immediate == []
        decoded[name] = {
            'raw_bounds': [hex(start), hex(end)], 'step': step,
            'mode': 'ARM' if mode == CS_MODE_ARM else 'Thumb',
            'movt_all': movt, 'movt_shadow_or_round_high': high,
            'immediate_0x60000000': round_immediate,
        }
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    context = []
    for offset in range(0x73f4, 0x7424, 4):
        ins = next(md.disasm(blobs['IPL'][offset:offset+4], offset, 1), None)
        assert ins is not None
        context.append({'raw_offset': f'0x{offset:08x}', 'bytes_hex': ins.bytes.hex(),
                        'mnemonic': ins.mnemonic, 'operands': ins.op_str})
    assert [(x['mnemonic'], x['operands']) for x in context] == [
        ('ldr', 'r1, [r4, #0x4c0]'), ('add', 'r2, r4, #0x4c0'),
        ('orr', 'r1, r1, #0x60000000'), ('str', 'r1, [r2]'),
        ('ldr', 'r1, [r4, #0x4d0]'), ('add', 'r2, r4, #0x4d0'),
        ('bic', 'r1, r1, #0x60000000'), ('str', 'r1, [r2]'),
        ('ldr', 'r1, [r4, #0x400]'), ('add', 'r2, r4, #0x400'),
        ('orr', 'r1, r1, #0x60000000'), ('str', 'r1, [r2]'),
    ]
    result = {
        'scope': 'exact unaligned raw words in saved IPL/ND1 plus simple decoded address constructors in bounded IPL windows',
        'container_sha256': manifest['source']['sha256'],
        'manifest_sha256': hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'sections': sections, 'decoded': decoded,
        'round_immediate_context': context,
        'positive_controls': {'IPL_raw_0x78': '0x23000000', 'ND1_raw_0': '0x99993031'},
        'limits': [
            'The three round-immediate 0x60000000 instructions are read/modify/write masks, not direct absolute-address loads; other arithmetic, indirect pointers, DMA, packed ND1 and unavailable BootROM remain possible.',
            'Decoded windows intentionally overapproximate code and include data; no full control-flow or reachability proof is claimed.',
            'The physical origin of 0x5ffe01cc, its value on boot and backend mode 5 remain unknown.',
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
