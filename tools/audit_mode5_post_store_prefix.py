#!/usr/bin/env python3
"""Prove the local object-index field survives the direct prefix to 0x2dea88."""

import json
from pathlib import Path
import re
import sys

from trusted_image import Image, sha


READ_ONLY_RANGES = {
    '2e57d4': (0x2e57d4, 0x2e57e0),
    '27cf2c': (0x27cf2c, 0x27cf38),
    '27cf44': (0x27cf44, 0x27cf50),
    '2e3b24': (0x2e3b24, 0x2e3b38),
    '2e43f8': (0x2e43f8, 0x2e440c),
    '2e4dd4': (0x2e4dd4, 0x2e4dec),
    '2e3aa8': (0x2e3aa8, 0x2e3abc),
    '2e4a48': (0x2e4a48, 0x2e4a58),
    '2e4260': (0x2e4260, 0x2e426c),
    '2e4284': (0x2e4284, 0x2e4290),
    '2e4290': (0x2e4290, 0x2e429c),
    '18e814': (0x18e814, 0x18e8dc),
    '18e8f0': (0x18e8f0, 0x18e9cc),
    '2e2be0': (0x2e2be0, 0x2e2ca8),
    '2dfdcc': (0x2dfdcc, 0x2dfdfc),
}

EXPECTED_PREFIX_CALLS = [
    ('0x002de8b8', '#0x2e57d4'),
    ('0x002de8f4', '#0x27cf2c'),
    ('0x002de900', '#0x27cf44'),
    ('0x002de910', '#0x18e8f0'),
    ('0x002de924', '#0x2e3b24'),
    ('0x002de950', '#0x2e43f8'),
    ('0x002de9b0', '#0x18e814'),
    ('0x002dea08', '#0x2e2be0'),
    ('0x002dea18', '#0x2e2be0'),
    ('0x002dea24', '#0x2dfdcc'),
    ('0x002dea5c', '#0x2e4dd4'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    prior = Path(__file__).resolve().parents[1] / 'evidence/mode5-object-index-producer-234-v3.json'
    assert prior.exists()
    prefix = im.disasm(0x2de8b8, 0x2dea88)
    calls = [x for x in prefix if x['mnemonic'] in ('bl', 'blx')]
    assert [(x['vma'], x['operands']) for x in calls] == EXPECTED_PREFIX_CALLS
    outgoing_branches = [x for x in prefix if x['mnemonic'].startswith('b') and
                         x['mnemonic'] not in ('bl', 'blx') and
                         x['operands'].startswith('#0x') and
                         not 0x2de8b8 <= int(x['operands'][1:], 16) < 0x2dea88]
    assert [(x['vma'], x['operands']) for x in outgoing_branches] == [
        ('0x002dea2c', '#0x2deaac'), ('0x002dea54', '#0x2deaac')]
    direct_stores = [x for x in prefix if x['mnemonic'].startswith(('str', 'stm'))]
    store_intervals = []
    for x in direct_stores:
        assert x['mnemonic'].startswith('str'), x
        match = re.search(r'\[r5(?:, #(0x[0-9a-f]+|\d+))?\]', x['operands'])
        assert match, x
        offset = int(match.group(1), 0) if match.group(1) else 0
        width = 1 if x['mnemonic'].startswith('strb') else 2 if x['mnemonic'].startswith('strh') else 4
        assert offset + width <= 0x16c or offset > 0x16f, x
        store_intervals.append({'vma': x['vma'], 'offset': offset, 'width': width})
    r5defs = [x for x in im.disasm(0x2de830, 0x2dea88)
              if x['operands'].startswith('r5,') and x['mnemonic'] not in ('cmp', 'tst', 'str')]
    assert [x['vma'] for x in r5defs] == ['0x002de830']

    bodies = {}
    for name, (start, end) in READ_ONLY_RANGES.items():
        body = im.disasm(start, end)
        assert not any(x['mnemonic'].startswith(('str', 'stm')) for x in body), name
        outgoing = [(x['vma'], x['operands']) for x in body
                    if x['mnemonic'].startswith('b') and x['mnemonic'] not in ('bl', 'blx', 'bx') and
                    x['operands'].startswith('#0x') and
                    not start <= int(x['operands'][1:], 16) < end]
        assert outgoing == ({'18e814': [('0x0018e81c', '#0xf6ac')],
                             '18e8f0': [('0x0018e904', '#0xf6ac')]}.get(name, [])), (name, outgoing)
        bodies[name] = {'start': f'0x{start:08x}', 'end_exclusive': f'0x{end:08x}',
                        'direct_calls': [(x['vma'], x['operands']) for x in body
                                         if x['mnemonic'] in ('bl', 'blx')],
                        'outgoing_branches': outgoing}
    assert bodies['2e2be0']['direct_calls'] == [
        ('0x002e2bf0', '#0x2db444'),
        ('0x002e2c20', '#0x2e4284'),
        ('0x002e2c34', '#0x2e4290'),
        ('0x002e2c98', '#0x2e4260')]
    assert bodies['2dfdcc']['direct_calls'] == [('0x002dfdd4', '#0x2e3aa8')]
    assert im.disasm(0x2db444, 0x2db44c)[-1]['operands'] == '#0x2e4a48'
    assert im.disasm(0x2de90c, 0x2de910)[0]['operands'] == 'r0, #0x64'
    assert [(x['mnemonic'], x['operands']) for x in im.disasm(0x2de990, 0x2de99c)] == [
        ('ldr', 'r0, [sl, #0x38]'), ('cmp', 'r0, #0'), ('beq', '#0x2de9b8')]
    assert not any(x['operands'].startswith('r0,') for x in im.disasm(0x2de99c, 0x2de9b0))
    assert im.disasm(0x2dea88, 0x2dea8c)[0]['operands'] == '#0x2dceb4'
    next_body = im.disasm(0x2dceb4, 0x2dcfd4)
    effectful_stores = [x for x in next_body if x['mnemonic'].startswith(('str', 'stm'))]
    assert effectful_stores

    evidence = {
        'scope': 'Direct local prefix from object field store 0x2de8b4 to call 0x2dea88',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_234_v3_sha256': sha(prior.read_bytes()),
        'prefix_calls': calls,
        'outgoing_branches_skip_the_boundary_call': outgoing_branches,
        'prefix_direct_stores': direct_stores,
        'prefix_direct_store_intervals_relative_to_object': store_intervals,
        'object_pointer_r5_definitions': r5defs,
        'read_only_function_windows': bodies,
        'next_callee_at_0x2dea88': im.disasm(0x2dea88, 0x2dea8c)[0],
        'next_callee_direct_stores': effectful_stores,
        'limits': [
            'The prefix result assumes normal returns and no asynchronous or indirect alias write to the object field.',
            'The division helpers have zero-input exits; the shown callers exclude them by r0=0x64 and a nonzero branch guard.',
            'The effectful 0x2dceb4 and subsequent 0x2dfc2c, later constructor code, and the 0x284038 consumer remain unresolved.',
            'No firmware or camera code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'verified_prefix_calls': len(calls),
                      'next_unresolved_callee': '0x2dceb4'}))


if __name__ == '__main__':
    main()
