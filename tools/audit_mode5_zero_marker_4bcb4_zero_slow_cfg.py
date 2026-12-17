#!/usr/bin/env python3
"""Bound the direct CFG of 4bcb4(0) when its entry count is exactly 1."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    body = im.disasm(0x4b5b4, 0x4bcb4)
    rows = {int(x['vma'], 16): x for x in body}
    windows = {
        'selected_entry': im.disasm(0xb17a8, 0xb17b0) + im.disasm(0x4bcb4, 0x4bcbc),
        'slow_prefix': im.disasm(0x4b5cc, 0x4b628),
        'two_results': im.disasm(0x4b724, 0x4b734) + im.disasm(0x4b838, 0x4b858),
        'read_service': im.disasm(0xfc90, 0xfc94) + im.disasm(0x2135cc, 0x2135d8),
        'write_service': im.disasm(0xfc80, 0xfc84) + im.disasm(0x2134fc, 0x213514),
        'tail': im.disasm(0x4bca8, 0x4bcb4),
    }
    allrows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb17a8: ('mov', 'r0, #0'), 0xb17ac: ('bl', '#0x4bcb4'),
        0x4bcb4: ('mov', 'r1, #0xf'), 0x4bcb8: ('b', '#0x4b5b4'),
        0x4b5fc: ('bl', '#0xfc90'),
        0x4b600: ('ldr', 'r1, [pc, #0x8cc]'),
        0x4b604: ('ldrb', 'r2, [r1]'),
        0x4b60c: ('cmp', 'r0, #0'),
        0x4b610: ('bne', '#0x4b72c'),
        0x4b618: ('cmp', 'r2, #1'),
        0x4b61c: ('bne', '#0x4b6a4'),
        0x4b724: ('mov', 'r0, #0'), 0x4b728: ('b', '#0x4b844'),
        0x4b838: ('mov', 'r0, #1'), 0x4b83c: ('b', '#0x4b844'),
        0x4b844: ('bl', '#0xfc80'),
        0x4b848: ('mov', 'r0, #0'),
        0x4b84c: ('strb', 'r0, [r4, #2]'),
        0x4b850: ('strb', 'r0, [r4, #1]'),
        0x4b854: ('b', '#0x4bca8'),
        0x4bca8: ('ldrb', 'r0, [r4]'),
        0x4bcac: ('strb', 'r0, [r4, #3]'),
        0x4bcb0: ('pop', '{r4, r5, r6, r7, pc}'),
        0xfc90: ('b', '#0x2135cc'),
        0x2135cc: ('ldr', 'r1, [pc, #0x2c]'),
        0x2135d0: ('ldrb', 'r0, [r1]'),
        0xfc80: ('b', '#0x2134fc'),
        0x2134fc: ('cmp', 'r0, #1'),
        0x213500: ('ldrls', 'r1, [pc, #0xfc]'),
        0x213504: ('strbls', 'r0, [r1]'),
        0x213508: ('movls', 'r0, #0'),
    }
    for addr, want in expected.items():
        got = allrows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, literal in {
        0x4b600: 0xc09b2ad0, 0x2135cc: 0xc1571699,
        0x213500: 0xc157169a,
    }.items():
        assert int(allrows[addr]['literal']['u32'], 16) == literal

    # The selected count=1 path enters at 4b5fc. A BL is one normal-return
    # edge; both sides of every BEQ/BNE remain possible. No runtime data is invented.
    edges = []
    pending = [0x4b5fc]
    seen = set()
    while pending:
        addr = pending.pop()
        if addr in seen:
            continue
        assert addr in rows, hex(addr)
        seen.add(addr)
        row = rows[addr]
        mnemonic, operands = row['mnemonic'], row['operands']
        if mnemonic == 'b':
            successors = [int(operands[1:], 16)]
        elif mnemonic in ('beq', 'bne'):
            successors = [int(operands[1:], 16), addr + 4]
        elif mnemonic == 'pop' and 'pc' in operands:
            successors = []
        else:
            assert not (mnemonic.startswith('b') and mnemonic not in ('bl', 'bic')), row
            successors = [addr + 4]
        for nxt in successors:
            assert nxt in rows, (hex(addr), hex(nxt))
            assert nxt > addr, (hex(addr), hex(nxt))
            edges.append((addr, nxt))
            pending.append(nxt)
    stores = [rows[a] for a in sorted(seen) if rows[a]['mnemonic'].startswith(('str', 'stm'))]
    calls = [rows[a] for a in sorted(seen) if rows[a]['mnemonic'] == 'bl']
    assert len(seen) == 153 and len(calls) == 94
    assert [int(x['vma'], 16) for x in stores] == [0x4b84c, 0x4b850, 0x4bcac]
    assert [a for a in seen if rows[a]['mnemonic'] == 'pop'] == [0x4bcb0]
    assert 0x4b840 not in seen
    # Removing 4b844 disconnects every finite path from the only return.
    cutseen, work = set(), [0x4b5fc]
    adjacency = {}
    for a, b in edges:
        adjacency.setdefault(a, []).append(b)
    while work:
        a = work.pop()
        if a in cutseen or a == 0x4b844:
            continue
        cutseen.add(a)
        work.extend(adjacency.get(a, []))
    assert 0x4bcb0 not in cutseen
    incoming = sorted(a for a, b in edges if b == 0x4b844)
    assert incoming == [0x4b728, 0x4b83c]

    prior = out.parent / 'mode5-zero-marker-46d28-case5-286-v1.json'
    result = {
        'scope': 'selected count=1 slow path of 4bcb4(0), direct CFG only',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'reachable_instruction_count': len(seen),
        'reachable_vmas': [hex(a) for a in sorted(seen)],
        'reachable_edges': [[hex(a), hex(b)] for a, b in sorted(edges)],
        'direct_stores': stores, 'callsite_count': len(calls), 'callsites': calls,
        'derived': {
            'read': 'fc90 reads u8[c1571699]; c09b2ad0 controls subsequent branch partition',
            'join': 'all finite normal-return local paths go through 4b844; incoming predecessors set r0 to 0 or 1',
            'write': 'fc80 writes r0 0/1 to c157169a; selected local tail clears c150c9ee/c150c9ed and copies c150c9ec to c150c9ef if r4 is preserved',
            'limits': '94 reachable BL sites are alternatives across branches, not all executed; transitive effects and preservation of r4 not proven',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
