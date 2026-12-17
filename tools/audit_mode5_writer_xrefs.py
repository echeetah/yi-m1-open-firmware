#!/usr/bin/env python3
"""Bounded A32 literal-xref and immediate-store census for config byte +0x1cc."""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES


def aligned_word_locations(image, value):
    return {name: [BASES[name] + off for off in range(0, len(blob)-3, 4)
                   if struct.unpack_from('<I', blob, off)[0] == value]
            for name, blob in image.blobs.items()}


def main():
    im = Image()
    blob = im.blobs['text']
    base = BASES['text']
    config_slots = aligned_word_locations(im, 0xc14038e4)
    slot_set = set(config_slots['text'])
    xrefs = []
    direct_stores = []
    store_patterns = {0x058001cc, 0x05a001cc, 0x05c001cc, 0x05e001cc}
    for off in range(0, len(blob)-3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        pc = base + off
        if (word & 0x0e5f0000) == 0x041f0000:
            disp = word & 0xfff
            target = pc + 8 + (disp if word & (1 << 23) else -disp)
            if target in slot_set:
                xrefs.append({'literal_slot': f'0x{target:08x}',
                              'instruction': im.disasm(pc, pc+4)[0]})
        if (word & 0x0ff00fff) in store_patterns:
            direct_stores.append(im.disasm(pc, pc+4)[0])
    assert len(config_slots['text']) == 55
    assert len(xrefs) == 119
    confirmed_zero = {0x000b07ac, 0x000b0b0c, 0x000f4f1c}
    observed = {int(r['vma'], 16) for r in direct_stores}
    assert confirmed_zero <= observed
    # A known nonzero word store is a second positive control for the store
    # pattern, but its base is unrelated to the camera preference structure.
    assert 0x0017e100 in observed
    data = {
        'scope': 'all exact aligned literal slots in trusted sections; all A32 PC-relative LDR to text slots; all positive-immediate A32 STR/STRB [+0x1cc] encodings; no alias completeness claim',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'config_base_literal_slots': {k: [f'0x{a:08x}' for a in v] for k, v in config_slots.items()},
        'config_base_pc_relative_ldr_xrefs': xrefs,
        'all_a32_direct_word_or_byte_stores_plus_0x1cc': direct_stores,
        'confirmed_zero_byte_stores_to_config': [im.disasm(a,a+4)[0] for a in sorted(confirmed_zero)],
        'shadow_literal_slots': {k: [f'0x{a:08x}' for a in v]
                                 for k, v in aligned_word_locations(im, 0x5ffe0000).items()},
    }
    assert data['shadow_literal_slots']['text'] == ['0x000f56d4']
    path = Path(__file__).resolve().parents[1] / 'evidence' / 'mode5-writer-xrefs-170.json'
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(path), 'config_slots': len(config_slots['text']),
                      'config_xrefs': len(xrefs), 'direct_store_candidates': len(direct_stores),
                      'confirmed_zero_config_stores': len(confirmed_zero)}))


if __name__ == '__main__':
    main()
