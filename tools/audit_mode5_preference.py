#!/usr/bin/env python3
"""Bounded, read-only A32 evidence for directive section 15.

This is deliberately a direct-instruction census, not a complete alias analysis.
"""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES


def main():
    image = Image()
    groups = {
        'boot_shadow_to_ram': (0x000f5508, 0x000f5550),
        'ram_to_runtime': (0x000b0af8, 0x000b0b20),
        'runtime_to_backend': (0x000b1934, 0x000b19c8),
        'backend_caller_guards': (0x000b1c28, 0x000b1c84),
        'usb_worker_overwrite': (0x003fd7c0, 0x003fd7ec),
        'ram_shadow_compare': (0x000f4b70, 0x000f4bac),
        'ram_to_shadow_and_storage_call': (0x000f4830, 0x000f48ec),
        'storage_call_guards': (0x000f4788, 0x000f47dc),
        'validator': (0x000b4ddc, 0x000b4de8),
        'copy_primitive': (0x0018cbb4, 0x0018cbc4),
    }
    evidence = {
        'method': 'SHA-checked trusted sections; A32 Capstone disassembly; bounded direct instruction census',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in image.manifest['sections']},
        'disassembly': {name: image.disasm(start, end) for name, (start, end) in groups.items()},
        'call_sites': image.branch_candidates((0x000f5508, 0x000b0ae8, 0x000b1930, 0x000b1c28)),
    }
    # Positive control: the established zero store must be found by the same
    # scanner used for the other direct STRB immediate +0x1cc candidates.
    text = image.blobs['text']
    candidates = []
    for offset in range(0, len(text) - 3, 4):
        word = struct.unpack_from('<I', text, offset)[0]
        if (word & 0x0ff00fff) == 0x05c001cc:
            addr = BASES['text'] + offset
            candidates.append(image.disasm(addr, addr + 4)[0])
    evidence['direct_strb_plus_0x1cc_candidates'] = candidates
    found = {int(row['vma'], 16) for row in candidates}
    assert {0x000b07ac, 0x000b0b0c, 0x000f4f1c} <= found
    assert [r['mnemonic'] for r in evidence['disassembly']['ram_to_runtime']
            if r['vma'] == '0x000b0b1c'] == ['strb']
    assert [r['mnemonic'] for r in evidence['disassembly']['runtime_to_backend']
            if r['vma'] == '0x000b19c4'] == ['bl']
    # 0x5ffe0000 is a RAM/shadow address; presence in a literal does not
    # establish its power-on origin or its physical persistence.
    slots = {}
    for value in (0x5ffe0000, 0xc1403d88, 0xc14038e4):
        slots[f'0x{value:08x}'] = [f'0x{BASES[name] + off:08x}'
                                  for name, blob in image.blobs.items()
                                  for off in range(0, len(blob) - 3, 4)
                                  if struct.unpack_from('<I', blob, off)[0] == value]
    assert slots['0x5ffe0000'] == ['0x000f56d4']
    evidence['exact_aligned_literal_slots'] = slots
    path = Path(__file__).resolve().parents[1] / 'evidence' / 'mode5-preference-168.json'
    path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(path), 'direct_strb_candidates': len(candidates),
                      'shadow_literal_slots': len(slots['0x5ffe0000']),
                      'callers_mode5_router': len(evidence['call_sites']['0x000b1930'])}))


if __name__ == '__main__':
    main()
