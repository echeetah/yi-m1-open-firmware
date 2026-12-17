#!/usr/bin/env python3
"""Bounded offline audit of direct ND1 identifiers and the known updater table."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, BASES, sha


ROOT = Path(__file__).resolve().parents[2]
FACTORY = ROOT / 'open-firmware/evidence/sections/factory_manifest.json'
TABLE = 0x54c1ec
EXPECTED = [('PTBL', 10), ('NPROG', 0), ('NPG', 0), ('NDATA', 1),
            ('ND1', 1), ('NLIPI', 2), ('NPI', 2), ('NDAT2', 3),
            ('ND2', 3), ('IPL', 5)]
XREFS = {
    0x10f88c: (0x10fbc8, 'ldr', 'r2, [pc, #0x334]'),
    0x10f904: (0x10fbc8, 'ldr', 'ip, [pc, #0x2bc]'),
    0x10fa68: (0x10fbc8, 'ldr', 'r1, [pc, #0x158]'),
    0x110048: (0x1101f4, 'ldr', 'r0, [pc, #0x1a4]'),
}


def offsets(data, needle):
    result = []
    pos = 0
    while (pos := data.find(needle, pos)) >= 0:
        result.append(pos)
        pos += 1
    return result


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    manifest = json.loads(FACTORY.read_text())
    factory = Path(manifest['source']['path']).read_bytes()
    assert len(factory) == manifest['source']['size']
    assert sha(factory) == manifest['source']['sha256']
    ipl_entry = next(x for x in manifest['container'] if x['section_id'] == 'IPL')
    ipl = factory[ipl_entry['body_offset']:ipl_entry['end_offset']]
    assert len(ipl) == ipl_entry['declared_length']
    assert sha(ipl) == ipl_entry['sha256']

    table = []
    for index, (expected_name, expected_type) in enumerate(EXPECTED):
        pointer = im.u32(TABLE + 8 * index)
        type_code = im.u32(TABLE + 8 * index + 4)
        name = im.string(pointer)
        assert (name, type_code) == (expected_name, expected_type)
        table.append({'index': index, 'record_vma': hex(TABLE + 8 * index),
                      'name_vma': hex(pointer), 'name': name, 'type_code': type_code})
    assert table[4]['name_vma'] == '0x54c251'
    assert [hex(BASES[n] + x) for n, b in im.blobs.items()
            for x in offsets(b, b'ND1')] == ['0x54c251']

    xrefs = []
    for pc, (slot, mnemonic, operands) in XREFS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands)
        assert int(row['literal']['vma'], 16) == slot
        assert row['literal']['u32'] == '0x0054c1ec'
        xrefs.append(row)
    loop = im.disasm(0x10fa64, 0x10fa80)
    assert [(r['mnemonic'], r['operands']) for r in loop] == [
        ('mov', 'fp, #0'), ('ldr', 'r1, [pc, #0x158]'),
        ('ldr', 'r1, [r1, fp, lsl #3]'), ('mov', 'r8, r1'),
        ('mov', 'r0, r4'), ('bl', '#0x11040c'), ('beq', '#0x10fb74')]
    assert (im.disasm(0x10fb78, 0x10fb80)[0]['mnemonic'],
            im.disasm(0x10fb78, 0x10fb80)[0]['operands']) == ('cmp', 'fp, #0xa')

    needles = {'ND1_ascii': b'ND1', 'nd1_first_word': struct.pack('<I', 0x99993031),
               'nd1_header_word_4': struct.pack('<I', 0x0005002a),
               'nd1_container_target_offset': struct.pack('<I', 0x01600000)}
    saved_stage_hits = {name: [hex(x) for x in offsets(ipl, needle)]
                        for name, needle in needles.items()}
    assert all(not hits for hits in saved_stage_hits.values())
    canonical_magic_hits = {name: [hex(BASES[name] + x) for x in offsets(blob, needles['nd1_first_word'])]
                            for name, blob in im.blobs.items()}
    assert all(not hits for hits in canonical_magic_hits.values())
    # The equal 0x8ec immediate is a local copy length, not by itself an ND1 reference.
    local_equal_length = [im.disasm(pc, pc + 4)[0] for pc in (0x1fec0c, 0x1fec10, 0x1fec14,
                                                             0x1fec18, 0x1fec38, 0x1fec3c,
                                                             0x1fec40, 0x1fec44)]
    assert local_equal_length[0]['literal']['u32'] == '0x000008ec'
    assert local_equal_length[4]['literal']['u32'] == '0x000008ec'
    assert local_equal_length[1]['literal']['u32'] == '0x001fd7a4'
    assert local_equal_length[2]['literal']['u32'] == '0x001fe010'

    result = {
        'scope': 'direct raw identifiers and a bounded updater table, not a full consumer census',
        'factory_sha256': sha(factory), 'ipl_sha256': sha(ipl),
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'name_table': table, 'name_table_xrefs': xrefs,
        'updater_table_loop': loop, 'updater_table_count_instruction': im.disasm(0x10fb78, 0x10fb80),
        'ipl_raw_direct_hits': saved_stage_hits,
        'canonical_main_nd1_first_word_hits': canonical_magic_hits,
        'equal_0x8ec_local_context': local_equal_length,
        'limits': [
            'The observed ND1 string is an updater-table entry; this does not exclude other boot-stage consumers.',
            'Negative raw-byte scans do not exclude computed addresses, packed formats, indirect readers, DMA or unavailable BootROM.',
            'An equal 0x8ec constant in unrelated local code does not establish a JPEG or ND1 reader.',
            'No first writer of 0x5ffe01cc, cold-boot NAND readback or backend-5 execution is established.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
