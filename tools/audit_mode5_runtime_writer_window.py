#!/usr/bin/env python3
"""Bounded A32 literal-to-STR window audit for runtime USB state c1401178."""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES

BASE = 0xc140116c
TARGET = BASE + 0xc
WINDOW = 0x80

CLASS = {
    (0x195b0, 0x195b4): 'copy_config_plus_1cc',
    (0x1a470, 0x1a4b0): 'false_return_then_new_base',
    (0x8dab8, 0x8dac0): 'copy_config_plus_1cc',
    (0x8e884, 0x8e888): 'copy_config_plus_1cc',
    (0xb07a8, 0xb07b0): 'zero_runtime_and_config',
    (0xb0b14, 0xb0b1c): 'validated_copy_config_plus_1cc',
    (0xb174c, 0xb1754): 'guard_early_return_zero',
    (0xb1a40, 0xb1a4c): 'copy_runtime_snapshot_c14c8e00',
    (0xc19b0, 0xc19b8): 'selector_branch_writes_zero',
    (0xc19e4, 0xc19ec): 'selector_branch_writes_one',
    (0x123414, 0x12346c): 'false_new_base_c1401074',
    (0x3fd78c, 0x3fd790): 'setter_zero_when_selector_zero',
    (0x3fd79c, 0x3fd7a0): 'setter_one_when_selector_one',
    (0x3fd79c, 0x3fd7c8): 'false_prior_branch_and_reload',
    (0x3fd7c0, 0x3fd7c8): 'setter_three_when_selector_two',
}


def main():
    im = Image()
    blob = im.blobs['text']
    base = BASES['text']
    slots = {base + off for off in range(0, len(blob) - 3, 4)
             if struct.unpack_from('<I', blob, off)[0] == BASE}
    target_slots = {base + off for off in range(0, len(blob) - 3, 4)
                    if struct.unpack_from('<I', blob, off)[0] == TARGET}
    loads = []
    pairs = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base + off
        disp = word & 0xfff
        slot = pc + 8 + (disp if word & (1 << 23) else -disp)
        if slot not in slots:
            continue
        source = im.disasm(pc, pc + 4)[0]
        reg = source['operands'].split(',', 1)[0]
        loads.append({'literal_slot': f'0x{slot:08x}', 'load': source})
        for item in im.disasm(pc + 4, min(pc + WINDOW, base + len(blob))):
            if not item['mnemonic'].startswith('str'):
                continue
            if f'[{reg}, #0xc]' not in item['operands']:
                continue
            key = (pc, int(item['vma'], 16))
            pairs.append({'load': source, 'store': item,
                          'classification': CLASS.get(key, 'UNCLASSIFIED')})
    keys = {(int(p['load']['vma'], 16), int(p['store']['vma'], 16)) for p in pairs}
    assert keys == set(CLASS), (sorted(keys - set(CLASS)), sorted(set(CLASS) - keys))
    assert len(slots) == 103 and len(loads) == 333 and not target_slots
    assert len(pairs) == 15
    # Controls for the classification: a return before a textual match,
    # and a genuine constant-one store after a fresh literal load.
    assert im.disasm(0x1a478, 0x1a47c)[0]['operands'] == 'lr'
    assert im.disasm(0xc19e8, 0xc19ec)[0]['operands'] == 'r0, #1'
    extra = [im.disasm(a, b) for a, b in [
        (0xb164c, 0xb165c), (0x310d14, 0x310d20),
        (0x3fd788, 0x3fd7d0), (0xc19d4, 0xc19f0),
        (0x1959c, 0x195b8), (0xb0b00, 0xb0b20)]]
    obj = {
        'scope': 'aligned exact BASE literals in text; A32 PC-relative LDR; textual same-register STR/STRB +0xc in next 0x80 bytes, manually classified; not a global writer proof',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'base': f'0x{BASE:08x}', 'target': f'0x{TARGET:08x}',
        'base_literal_slots': [im.span(x, 4) for x in sorted(slots)],
        'direct_target_literal_slots': [im.span(x, 4) for x in sorted(target_slots)],
        'loads': loads, 'window_pairs': pairs,
        'classification_windows': extra,
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-runtime-writer-window-179.json'
    out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'base_slots': len(slots),
                      'loads': len(loads), 'textual_pairs': len(pairs)}))


if __name__ == '__main__':
    main()
