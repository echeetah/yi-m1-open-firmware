#!/usr/bin/env python3
"""Verify whether the IPL section0 transfer list directly covers the USB shadow."""

import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT / 'open-firmware'
SHADOW_START = 0x5ffe0000
SHADOW_END = SHADOW_START + 0x4a0


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    manifest = json.loads((OPEN/'evidence/sections/factory_manifest.json').read_text())
    contract = json.loads((OPEN/'evidence/ipl/contract.json').read_text())
    container = (ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin').read_bytes()
    assert len(container) == manifest['source']['size']
    assert sha(container) == manifest['source']['sha256']
    sections = {}
    for entry in manifest['container']:
        if entry['section_id'] not in (None, 'IPL'):
            continue
        blob = container[entry['body_offset']:entry['end_offset']]
        assert len(blob) == entry['declared_length']
        assert sha(blob) == entry['sha256']
        name = 'section0' if entry['section_id'] is None else 'ipl'
        assert len(blob) == contract['inputs'][name]['bytes']
        assert sha(blob) == contract['inputs'][name]['sha256']
        sections[name] = blob
    assert set(sections) == {'section0', 'ipl'}
    section0 = sections['section0']
    record_checks = []
    for rec in contract['section_records']:
        off = rec['record_section0_offset']
        expected = bytes.fromhex(rec['record_bytes_hex'])
        assert len(expected) == 24
        assert section0[off:off+24] == expected
        record_checks.append({'name': rec['name'], 'offset': f'0x{off:08x}',
                              'address': f'0x{rec["address"]:08x}',
                              'length': rec['length'], 'record_bytes_hex': expected.hex()})
    assert len(record_checks) == 55
    transfers = []
    for row in contract['transfer_contract']:
        start, length = row['target_vma'], row['target_length']
        end = start + length
        overlaps = bool(length and start < SHADOW_END and SHADOW_START < end)
        transfers.append({'source': row['name'], 'target': row['target_name'],
                          'start': f'0x{start:08x}', 'end_exclusive': f'0x{end:08x}',
                          'length': length, 'path': row['path_from_79c0'],
                          'overlaps_shadow': overlaps})
    assert len(transfers) == 10
    assert not any(t['overlaps_shadow'] for t in transfers)
    nonzero = [t for t in transfers if t['length']]
    assert len(nonzero) == 7
    evidence = {
        'scope': 'exact linked section0 records and established IPL section-loader transfer contract',
        'container_sha256': manifest['source']['sha256'],
        'section0_sha256': sha(section0),
        'ipl_sha256': sha(sections['ipl']),
        'ipl_contract_sha256': sha((OPEN/'evidence/ipl/contract.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'shadow_range': [f'0x{SHADOW_START:08x}', f'0x{SHADOW_END:08x}'],
        'verified_records': record_checks,
        'transfers': transfers,
        'conclusion': 'No listed section0-to-RAM IPL transfer target overlaps the 0x5ffe0000..0x5ffe04a0 shadow.',
        'limits': [
            'This excludes only the 10 transfers in the established section-loader contract.',
            'Separate IPL NAND reads, DMA, BootROM, other partitions, computed destinations and runtime writes remain possible.',
            'No NAND bytes, RAM values or camera behavior were observed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'verified_records': len(record_checks),
                      'transfers': len(transfers), 'shadow_overlaps': 0}))


if __name__ == '__main__':
    main()
