#!/usr/bin/env python3
"""Bounded literal check for the USB preference RAM shadow in the update stages.

This reads only the factory update file and the canonical decoded sections.
The negative result is deliberately limited to aligned exact words and A32
MOVT in the known IPL main-payload window.
"""

import hashlib
import json
from pathlib import Path
import struct

import capstone

from trusted_image import Image


ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT / 'open-firmware'
MANIFEST = OPEN / 'evidence/sections/factory_manifest.json'
TARGETS = (0x5FFE0000, 0x5FFE01CC, 0xC14038E4)


def words(blob, value):
    return [offset for offset in range(0, len(blob) - 3, 4)
            if struct.unpack_from('<I', blob, offset)[0] == value]


def main():
    manifest = json.loads(MANIFEST.read_text())
    source = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
    raw = source.read_bytes()
    assert len(raw) == manifest['source']['size']
    assert hashlib.sha256(raw).hexdigest() == manifest['source']['sha256']
    sections = {}
    for entry in manifest['container']:
        if entry['section_id'] not in ('ND1', 'IPL'):
            continue
        name = entry['section_id']
        start, end = entry['body_offset'], entry['end_offset']
        body = raw[start:end]
        assert len(body) == entry['declared_length']
        assert hashlib.sha256(body).hexdigest() == entry['sha256']
        sections[name] = {
            'file_offset': f'0x{start:08x}', 'length': len(body),
            'sha256': entry['sha256'],
            'aligned_exact_word_offsets': {
                f'0x{value:08x}': [f'0x{x:08x}' for x in words(body, value)]
                for value in TARGETS
            },
        }
        if name == 'IPL':
            ipl = body
        else:
            assert words(body, 0x99993031) == [0]
    assert words(ipl, 0x23000000) and 0x78 in words(ipl, 0x23000000)
    sections['IPL']['positive_control_0x23000000'] = [
        f'0x{x:08x}' for x in words(ipl, 0x23000000)]
    sections['ND1']['positive_control_0x99993031'] = ['0x00000000']

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    movt = []
    # The bootstrap loads the main IPL payload from raw 0x4000. Its confirmed
    # runtime read ends at raw 0x11800; classify only aligned A32 decodes here.
    for offset in range(0x4000, 0x11800, 4):
        vma = 0x23000000 + offset - 0x4000
        ins = next(md.disasm(ipl[offset:offset + 4], vma), None)
        if ins and ins.mnemonic.startswith('movt') and '#0x5ffe' in ins.op_str:
            movt.append({'raw_offset': f'0x{offset:08x}', 'vma': f'0x{vma:08x}',
                         'bytes_hex': ipl[offset:offset + 4].hex(),
                         'instruction': f'{ins.mnemonic} {ins.op_str}'})
    sections['IPL']['main_payload_a32_movt_0x5ffe'] = movt
    sections['IPL']['main_payload_scan_raw_range'] = ['0x00004000', '0x00011800']

    image = Image()
    decoded = image.blobs['text']
    assert words(decoded, 0x5FFE0000) == [0xF56D4 - 0x2000]
    evidence = {
        'method': 'SHA-checked update bodies; aligned exact little-endian words; '
                  'A32 MOVT #0x5ffe in confirmed main IPL payload only',
        'scope_limit': 'No claim about Thumb, computed aliases, DMA, other NAND '
                       'contents, runtime RAM, or BootROM code',
        'source_sha256': manifest['source']['sha256'],
        'sections': sections,
        'positive_control_main_text_shadow_literal': image.span(0xF56D4, 4),
        'main_boot_windows': {
            'startup_order': image.disasm(0xDBAC, 0xDBC0),
            'shadow_copy': image.disasm(0xF5508, 0xF5558),
        },
    }
    assert not any(sections[name]['aligned_exact_word_offsets'][f'0x{v:08x}']
                   for name in sections for v in TARGETS)
    assert not movt
    output = OPEN / 'evidence/mode5-shadow-stage-189.json'
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'IPL_bytes': len(ipl),
                      'ND1_bytes': sections['ND1']['length'],
                      'exact_target_words': 0, 'IPL_A32_movt_5ffe': 0}))


if __name__ == '__main__':
    main()
