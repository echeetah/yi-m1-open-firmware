#!/usr/bin/env python3
"""Bound two +0x1cc stores whose bases come from an indexed register table."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


FUNCTIONS = {
    0x25da1c: {
        'table_load': 0x25da20, 'base_load': 0x25da28,
        'branch': 0x25da3c, 'target': 0x25df3c, 'store': 0x25df80,
        'base': 0x30220024, 'direct_count': 21,
        'literal_one': [0x250fdc, 0x251cb8, 0x2527b0, 0x2704f0, 0x274858, 0x27e950],
        'bit_one': [0x289e98, 0x28e528, 0x28eb74, 0x28f360, 0x294a4c,
                    0x297268, 0x29cca4, 0x29dbf0, 0x2a06d4],
    },
    0x254050: {
        'table_load': 0x254054, 'base_load': 0x25405c,
        'branch': 0x254070, 'target': 0x2544a4, 'store': 0x2545ac,
        'base': 0x30230014, 'direct_count': 17,
        'literal_one': [0x24f678, 0x27466c, 0x275d9c, 0x276808, 0x2772e4, 0x27e900],
        'bit_one': [0x29ca20, 0x29d844, 0x2a03fc],
    },
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    table = 0x853ca0
    assert im.read(table, 8) == bytes.fromhex('0000000000000300')
    carrier = 0xc14038e4 + 0x1cc
    evidence_functions = []
    callers = im.branch_candidates(FUNCTIONS)
    for entry, spec in FUNCTIONS.items():
        table_load = im.disasm(spec['table_load'], spec['table_load'] + 4)[0]
        base_load = im.disasm(spec['base_load'], spec['base_load'] + 4)[0]
        branch = im.disasm(spec['branch'], spec['branch'] + 4)[0]
        store = im.disasm(spec['store'], spec['store'] + 4)[0]
        assert int(table_load['literal']['u32'], 16) == table
        assert int(base_load['literal']['u32'], 16) == spec['base']
        assert branch['mnemonic'] == 'beq' and branch['operands'] == f"#0x{spec['target']:x}"
        assert store['mnemonic'] == 'str' and store['operands'].endswith('[r2, #0x1cc]')
        branch_path = im.disasm(spec['target'], spec['store'] + 4)
        assert not any(x['mnemonic'] in ('bl', 'blx') for x in branch_path)
        assert not any(x['operands'].startswith('r2,') and x['mnemonic'] not in ('str', 'strb', 'strh', 'cmp', 'tst')
                       for x in branch_path)
        entry_rows = im.disasm(entry, spec['branch'] + 4)
        assert any(x['mnemonic'] == 'ldr' and x['operands'] == 'r1, [r2, r1, lsl #2]' for x in entry_rows)
        assert any(x['mnemonic'] == 'add' and x['operands'] == 'r2, r1, r2' for x in entry_rows)
        direct = [int(x['vma'], 16) for x in callers[f'0x{entry:08x}']]
        assert len(direct) == spec['direct_count']
        bounded = set(spec['literal_one'] + spec['bit_one'])
        assert bounded <= set(direct)
        bounded_rows = []
        for a in sorted(bounded):
            window = im.disasm(a - 16, a + 4)
            call = window[-1]
            assert call['mnemonic'].startswith('bl') and call['operands'] == f'#0x{entry:x}'
            assignments = [x for x in window[:-1] if x['operands'].startswith('r1,') and
                           x['mnemonic'] not in ('str', 'strb', 'strh', 'cmp', 'tst')]
            assert assignments
            last = assignments[-1]
            if a in spec['literal_one']:
                assert last['mnemonic'] in ('mov', 'moveq') and last['operands'] == 'r1, #1', last
                if last['mnemonic'] == 'moveq':
                    assert call['mnemonic'] == 'bleq'
            else:
                assert ((last['mnemonic'] == 'and' and last['operands'].endswith('#1')) or
                        (last['mnemonic'] == 'lsr' and last['operands'].endswith('#0x1f'))), last
            assert not any(x['mnemonic'] in ('bl', 'blx') for x in window[window.index(last) + 1:-1])
            bounded_rows.append({'callsite': f'0x{a:08x}', 'index_definition': last, 'call': call})
        required = (carrier - 0x1cc - spec['base']) & 0xffffffff
        absence = {name: blob.count(required.to_bytes(4, 'little')) for name, blob in im.blobs.items()}
        assert all(count == 0 for count in absence.values())
        destinations = {str(i): f"0x{(spec['base'] + im.u32(table + 4*i) + 0x1cc) & 0xffffffff:08x}"
                        for i in (0, 1)}
        assert carrier not in [int(v, 16) for v in destinations.values()]
        evidence_functions.append({
            'entry': f'0x{entry:08x}', 'table_load': table_load, 'base_load': base_load,
            'branch_to_store_path': branch, 'store': store,
            'branch_path_instruction_count': len(branch_path),
            'known_index_destinations': destinations,
            'required_table_word_to_hit_carrier': f'0x{required:08x}',
            'required_word_occurrences_in_saved_sections': absence,
            'direct_a32_callers': callers[f'0x{entry:08x}'],
            'bounded_index_0_or_1_callers': bounded_rows,
            'other_direct_callers': [f'0x{a:08x}' for a in direct if a not in bounded],
        })
    previous = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-multiply-low-bits-230.json'
    assert previous.exists()
    evidence = {
        'scope': 'Two table-indexed +0x1cc stores, entry-to-store branches, known index callers, carrier-alias word absence',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_230_evidence_sha256': sha(previous.read_bytes()),
        'table_first_two_words': im.span(table, 8),
        'carrier_byte': f'0x{carrier:08x}',
        'functions': evidence_functions,
        'limits': [
            'A32 direct caller census is not a complete call graph.',
            'Index values from other direct callers and indirect calls are not bounded here.',
            'The negative table scan covers saved text/rodata/data, not arbitrary runtime memory reached by an invalid index.',
            'The remaining 21 conservative carrier candidates are not decremented by this bounded result.',
            'No firmware or camera code was executed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out),
                      'bounded_direct_calls': sum(len(x['bounded_index_0_or_1_callers']) for x in evidence_functions),
                      'direct_calls': sum(len(x['direct_a32_callers']) for x in evidence_functions)}))


if __name__ == '__main__':
    main()
