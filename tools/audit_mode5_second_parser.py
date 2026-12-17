#!/usr/bin/env python3
"""Bounded read-only audit of the second 0xca04 record producer candidate."""
import json
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    table = list(im.read(0x26904, 20))
    destinations = [0x26908 + 4 * index for index in table]
    assert destinations[:7] == [0x26918, 0x26924, 0x26a60,
                                0x26930, 0x2693c, 0x26950, 0x26960]
    assert destinations[7:11] == [0x2697c] * 4
    assert destinations[15] == 0x2696c
    assert im.disasm(0x2fe4cc, 0x2fe4d8)[1]['operands'] == 'r0, #1'
    assert im.disasm(0x26e4c, 0x26e58)[1]['operands'] == 'r4, #0'
    # Explicit straight-line record outputs of the switch cases. A zero return
    # or nested callee side effects are deliberately outside this assertion.
    explicit_pairs = {
        1: (1, 11), 2: (1, 10), 4: (1, 6),
        5: (12, 10), 6: (14, 15), 7: (14, 14),
        12: (13, 8), 13: (13, 8), 14: (13, 8), 15: (13, 8),
        16: (1, 2),
    }
    # For 13, r2=input code=13 and r5=8; r4=13 for 12/14/15.
    assert all(pair != (1, 4) for pair in explicit_pairs.values())
    ranges = {
        'second_caller': (0x26ae4, 0x26b10),
        'switch_prologue_and_explicit_cases': (0x268d4, 0x2697c),
        'switch_remaining_cases': (0x2697c, 0x26a6c),
        'helper_26824': (0x26824, 0x268d4),
        'helper_2fe4cc': (0x2fe4cc, 0x2fe4d8),
        'helper_26e4c': (0x26e4c, 0x26e58),
    }
    data = {
        'scope': 'Only explicit writes in the 0x268d4 switch and its visible helper 0x26824; no claim about nested callee side effects or runtime delivery',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'switch_table': {**im.span(0x26904, 20), 'entries': [
            {'input_code': i + 1, 'offset': f'0x{value:02x}',
             'target': f'0x{destinations[i]:08x}',
             'explicit_pair': list(explicit_pairs[i + 1]) if i + 1 in explicit_pairs else None}
            for i, value in enumerate(table)]},
        'disassembly': {name: im.disasm(start, end) for name, (start, end) in ranges.items()},
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-second-parser-172.json'
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'switch_entries': len(table),
                      'explicit_pairs': len(explicit_pairs), 'explicit_target_pair_1_4': False}))


if __name__ == '__main__':
    main()
