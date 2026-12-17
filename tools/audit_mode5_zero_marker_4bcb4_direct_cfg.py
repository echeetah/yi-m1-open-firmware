#!/usr/bin/env python3
"""Bound direct stores of the selected 4bcb4(1) path; BL effects stay open."""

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
    entry = im.disasm(0xb1794, 0xb179c)
    trampoline = im.disasm(0x4bcb4, 0x4bcbc)
    body = im.disasm(0x4b5b4, 0x4bcb4)
    rows = {int(x['vma'], 16): x for x in body}

    def check(addr, mnemonic, operands):
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(addr), row)

    assert (entry[0]['mnemonic'], entry[0]['operands']) == ('mov', 'r0, #1')
    assert (entry[1]['mnemonic'], entry[1]['operands']) == ('bl', '#0x4bcb4')
    assert [(x['mnemonic'], x['operands']) for x in trampoline] == [
        ('mov', 'r1, #0xf'), ('b', '#0x4b5b4')]
    check(0x4b5b8, 'mov', 'r5, r1')
    check(0x4b5bc, 'ldr', 'r4, [pc, #0x914]')
    assert rows[0x4b5bc]['literal']['u32'] == '0xc150c9ec'
    check(0x4b5c0, 'cmp', 'r0, #0')
    check(0x4b5c4, 'ldrb', 'r0, [r4]')
    check(0x4b5c8, 'bne', '#0x4b858')
    check(0x4bc90, 'ldrb', 'r0, [r4, #2]')
    check(0x4bc94, 'orr', 'r0, r0, r5')
    check(0x4bc9c, 'strb', 'r0, [r4, #2]')
    check(0x4bca4, 'strb', 'r1, [r4]')
    check(0x4bcac, 'strb', 'r0, [r4, #3]')
    check(0x4bcb0, 'pop', '{r4, r5, r6, r7, pc}')

    # r0=1 makes the branch at 4b5c8 certain. Treat every BL as returning
    # normally, while retaining both successors for all conditional branches.
    seen = set()
    pending = [0x4b858]
    edges = []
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
            edges.append((addr, nxt))
            pending.append(nxt)

    stores = [rows[a] for a in sorted(seen) if rows[a]['mnemonic'].startswith(('str', 'stm'))]
    assert [int(x['vma'], 16) for x in stores] == [0x4bc9c, 0x4bca4, 0x4bcac]
    calls = [rows[a] for a in sorted(seen) if rows[a]['mnemonic'] == 'bl']
    assert len(seen) == 279 and len(calls) == 154
    assert [a for a in seen if rows[a]['mnemonic'] == 'pop'] == [0x4bcb0]
    assert 0x4bc90 in seen

    prior = out.parent / 'mode5-zero-marker-38858-281-v1.json'
    result = {
        'scope': 'direct control flow and stores of 4bcb4(1), normal BL returns only',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'selected_entry': entry, 'trampoline': trampoline,
        'body': body,
        'reachable_instruction_count': len(seen),
        'reachable_vmas': [hex(a) for a in sorted(seen)],
        'reachable_edges': [[hex(a), hex(b)] for a, b in sorted(edges)],
        'direct_stores': stores,
        'callsite_count': len(calls),
        'callsites': calls,
        'derived': {
            'conditional_direct_store_targets': ['c150c9ee', 'c150c9ec', 'c150c9ef'],
            'tail': 'if nested calls preserve r4=base and r5=0x0f, at 4bc90: byte[base+2] |= 0x0f; byte[base] += 1 modulo 256; byte[base+3] = new byte[base] on normal returns',
            'limits': '154 BL callsites may have transitive RAM/MMIO effects or change r4/r5; this CFG proof is not preference noninterference',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
