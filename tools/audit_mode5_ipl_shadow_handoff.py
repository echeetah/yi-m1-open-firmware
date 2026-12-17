#!/usr/bin/env python3
"""Bounded offline IPL/ND1 check for a literal shadow origin and IPL handoff."""

import json
from pathlib import Path
import struct
import sys

import capstone

from trusted_image import Image, sha


ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT / 'open-firmware'
SOURCE = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
MANIFEST = OPEN / 'evidence/sections/factory_manifest.json'


def rows(blob, start, end):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    result = []
    for address in range(start, end, 4):
        offset = 0x4000 + address - 0x23000000
        raw = blob[offset:offset+4]
        ins = next(md.disasm(raw, address), None)
        assert ins is not None
        result.append({'vma': f'0x{address:08x}', 'raw_offset': f'0x{offset:08x}',
                       'bytes_hex': raw.hex(), 'mnemonic': ins.mnemonic, 'operands': ins.op_str})
    return result


def near_words(blob):
    return [{'raw_offset': f'0x{index*4:08x}', 'word': f'0x{word:08x}'}
            for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4]))
            if 0x5ff00000 <= word < 0x60000000]


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    manifest = json.loads(MANIFEST.read_text())
    raw = SOURCE.read_bytes()
    assert len(raw) == manifest['source']['size']
    assert sha(raw) == manifest['source']['sha256']
    sections = {}
    for name in ['IPL', 'ND1']:
        entry = next(x for x in manifest['container'] if x['section_id'] == name)
        blob = raw[entry['body_offset']:entry['end_offset']]
        assert len(blob) == entry['declared_length']
        assert sha(blob) == entry['sha256']
        sections[name] = {'sha256': sha(blob), 'length': len(blob),
                          'aligned_words_0x5ff00000_to_0x5fffffff': near_words(blob)}
        assert sections[name]['aligned_words_0x5ff00000_to_0x5fffffff'] == []
        if name == 'IPL':
            ipl = blob
            assert struct.unpack_from('<I', blob, 0x78)[0] == 0x23000000
        else:
            assert struct.unpack_from('<I', blob, 0)[0] == 0x99993031
    after_loader = rows(ipl, 0x230004c8, 0x2300053c)
    index = {int(x['vma'], 16): x for x in after_loader}
    assert (index[0x230004c8]['mnemonic'], index[0x230004c8]['operands']) == ('bl', '#0x230000cc')
    assert (index[0x230004e8]['mnemonic'], index[0x230004e8]['operands']) == ('bl', '#0x2300302c')
    assert (index[0x230004ec]['mnemonic'], index[0x230004ec]['operands']) == ('bl', '#0x230048c0')
    assert (index[0x23000538]['mnemonic'], index[0x23000538]['operands']) == ('blx', 'r0')
    assert [(x['vma'], x['operands']) for x in after_loader if x['mnemonic'] == 'bl'] == [
        ('0x230004c8', '#0x230000cc'),
        ('0x230004dc', '#0x2300302c'),
        ('0x230004e8', '#0x2300302c'),
        ('0x230004ec', '#0x230048c0'),
    ]
    cp15_helper = rows(ipl, 0x230048c0, 0x230048d8)
    assert [(x['mnemonic'], x['operands']) for x in cp15_helper] == [
        ('mrc', 'p15, #0, r3, c1, c0, #0'),
        ('mov', 'r1, #0x1000'),
        ('add', 'r1, r1, #5'),
        ('bic', 'r3, r3, r1'),
        ('mcr', 'p15, #0, r3, c1, c0, #0'),
        ('bx', 'lr'),
    ]
    image = Image()
    assert image.u32(0xf56d4) == 0x5ffe0000
    evidence = {
        'scope': 'SHA-checked aligned 0x5ffxxxxx word scan in saved IPL/ND1; direct IPL main-entry post-section-loader handoff',
        'source_sha256': sha(raw), 'manifest_sha256': sha(MANIFEST.read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'sections': sections,
        'positive_controls': {
            'IPL_raw_0x78': '0x23000000', 'ND1_raw_0': '0x99993031',
            'main_text_literal_0xf56d4': image.span(0xf56d4, 4),
        },
        'ipl_after_section_loader_window': after_loader,
        'ipl_cp15_helper': cp15_helper,
        'limits': [
            'No aligned near-shadow word does not exclude arithmetic address construction, unaligned data, runtime tables or BootROM.',
            'The post-loader main-entry window does not classify nested effects of the printf-like 0x2300302c call.',
            'Earlier IPL calls, callbacks, indirect transfers, DMA and the physical origin of 0x5ffe01cc remain open.',
            'No runtime preference value or backend mode 5 execution is established.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'IPL_near_words': 0,
                      'ND1_near_words': 0, 'handoff': '0x23000538 BLX r0'}))


if __name__ == '__main__':
    main()
