#!/usr/bin/env python3
"""Read-only leaf/callee cutset for the saved raw callback's 0x6eb44 root."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


PARENT_CALLS = {
    0x6ebdc: '#0xe76c8',
    0x6ebfc: '#0xe8778',
    0x6ec04: '#0xeaf18',
    0x6ec18: '#0x665e0',
    0x6ec1c: '#0x6d1d8',
    0x6ec24: '#0x6d214',
    0x6ec30: '#0x6d160',
    0x6ec78: '#0x5f0e4',
}

LEAVES = {
    'global_flag_getter_e76c8': (0xe76c8, 0xe76d8, []),
    'index_getter_e8778': (0xe8778, 0xe87ac, []),
    'range_getter_eaf18': (0xeaf18, 0xeaf3c, []),
    'two_word_getter_665e0': (0x665e0, 0x665f4, ['#0x11b9e4']),
    'two_word_getter_leaf_11b9e4': (0x11b9e4, 0x11b9f0, []),
    'pair_lookup_6d1d8': (0x6d1d8, 0x6d214, []),
    'table_limit_6d214': (0x6d214, 0x6d258, ['#0x67fc8', '#0x6b690']),
    'signed_byte_getter_67fc8': (0x67fc8, 0x67fd4, []),
    'comparison_5f0e4': (0x5f0e4, 0x5f0f0, []),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    parent = []
    for pc, target in PARENT_CALLS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == ('bl', target), (hex(pc), row)
        parent.append(row)
    leaves = {}
    for name, (a, b, expected_calls) in LEAVES.items():
        rows = im.disasm(a, b)
        # A32 ``blt`` is a conditional *branch*, not a ``bl`` call.
        calls = [r['operands'] for r in rows if r['mnemonic'] in ('bl', 'blx')]
        assert calls == expected_calls, (name, calls)
        stores = [r for r in rows if r['mnemonic'].startswith(('str', 'stm', 'swp'))]
        assert all(r['vma'] == '0x000665e0' and r['operands'] == 'lr, [sp, #-4]!' for r in stores), (name, stores)
        leaves[name] = {'start': f'0x{a:08x}', 'end_exclusive': f'0x{b:08x}',
                        'rows': rows, 'direct_calls': calls, 'stores': stores}
    assert im.disasm(0x6d21c, 0x6d220)[0]['operands'] == 'r0, #0'
    result = {
        'scope': 'Selected direct callees of 0x6eb44, with 0x6d214 case-zero dependency',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'parent_calls': parent, 'bounded_functions': leaves,
        'limitations': [
            'This is a cutset for the named call sites only; other 0x6eb44 calls, including 0x6d160, are not cleared.',
            'The 0x6d214 -> 0x6b690 call carries key zero; its branch is proven separately in raw-mode-case0-bridge evidence.',
            'The 0x665e0 stack LR save is not an external store; the selected getters and lookups have no other direct stores.',
            'Runtime RAM values and active raw callback registration are not observed.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(parent)} parent calls; {len(leaves)} bounded functions')


if __name__ == '__main__':
    main()
