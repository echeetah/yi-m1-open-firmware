#!/usr/bin/env python3
"""Bound the exact-literal writer of c14e11ca and its timing vs CA04 guard."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image


TARGET = 0xc14e11ca
SLOTS = [0x1dea0, 0x2ba4c, 0xb1e60]
REFS = {0x1dea0: [0x1d5b8], 0x2ba4c: [0x2b6b4], 0xb1e60: [0xb1780]}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    found = []
    for name, blob in im.blobs.items():
        for off in range(0, len(blob) - 3, 4):
            if struct.unpack_from('<I', blob, off)[0] == TARGET:
                found.append(BASES[name] + off)
    assert found == SLOTS, [hex(x) for x in found]
    references = {slot: [] for slot in SLOTS}
    blob = im.blobs['text']
    for off in range(0, len(blob) - 3, 4):
        w = struct.unpack_from('<I', blob, off)[0]
        # A32 literal LDR: single-data transfer, immediate, pre-indexed,
        # no writeback, load, PC base; signed 12-bit offset via U flag.
        if (w & 0x0f7f0000) != 0x051f0000:
            continue
        addr = BASES['text'] + off
        disp = w & 0xfff
        lit = addr + 8 + (disp if w & 0x00800000 else -disp)
        if lit in references:
            references[lit].append(addr)
    assert references == REFS, {hex(k): [hex(x) for x in v] for k, v in references.items()}
    windows = {
        'event_entry': im.disasm(0x1cfd8, 0x1d024),
        'ca04_case': im.disasm(0x1d250, 0x1d268),
        'marker_exit': im.disasm(0x1d5ac, 0x1d5c8),
        'marker_store': im.disasm(0x38a4f0, 0x38a4fc),
        'other_reader': im.disasm(0x2b6b0, 0x2b6c0),
        'guard_reader': im.disasm(0xb177c, 0xb178c),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0x1cfd8: ('push', '{r4, r5, r6, r7, sl, fp, lr}'),
        0x1cfe0: ('mov', 'sl, r0'),
        0x1cfe8: ('ldr', 'r7, [pc, #0xdc]'),
        0x1cfec: ('ldrh', 'r6, [sl]'),
        0x1d020: ('b', '#0x1d0dc'),
        0x1d25c: ('mov', 'r0, r6'),
        0x1d260: ('bl', '#0xb1c28'),
        0x1d264: ('b', '#0x1d5ac'),
        0x1d5ac: ('ldr', 'r0, [pc, #0x8e8]'),
        0x1d5b0: ('add', 'r0, r0, r7'),
        0x1d5b4: ('subs', 'r0, r0, r6'),
        0x1d5b8: ('ldr', 'r1, [pc, #0x8e0]'),
        0x1d5bc: ('bl', '#0x38a4f0'),
        0x38a4f0: ('movne', 'r0, #1'),
        0x38a4f4: ('strb', 'r0, [r1]'),
        0x38a4f8: ('mov', 'pc, lr'),
        0x2b6b4: ('ldr', 'r1, [pc, #0x390]'),
        0x2b6b8: ('bl', '#0xf6e48'),
        0xb177c: ('bl', '#0xa295c'),
        0xb1780: ('ldr', 'r1, [pc, #0x6d8]'),
        0xb1784: ('bl', '#0xf6e48'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    literals = {
        0x1cfe8: '0x0000c30e', 0x1d5ac: '0x000006f8',
        0x1d5b8: '0xc14e11ca', 0x2b6b4: '0xc14e11ca',
        0xb1780: '0xc14e11ca',
    }
    for addr, want in literals.items():
        assert rows[addr]['literal']['u32'] == want, (hex(addr), rows[addr])
    assert 0xc30e + 0x6f8 == 0xca06
    assert (0xca06 - 0xca04) == 2
    prior = out.parent / 'mode5-first-guard-ipc-278-v2.json'
    dispatch = out.parent / 'mode5-event-ca04-171-v6.json'
    dispatch_run = out.parent / 'mode5-event-ca04-171-v6-run.json'
    assert json.loads(dispatch_run.read_text())['exit_code'] == 0
    result = {
        'scope': 'exact aligned literal and A32 PC-relative LDR census for c14e11ca; selected CA04 dispatch ordering',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'ca04_dispatch_evidence_sha256': hashlib.sha256(dispatch.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'literal_slots': [hex(x) for x in SLOTS],
        'pc_relative_refs': {hex(k): [hex(x) for x in v] for k, v in REFS.items()},
        'windows': windows,
        'derived': {
            'writer': '1d5ac computes 0xca06-event_u16, 38a4f0 stores 0 if zero else 1 to c14e11ca on normal common return',
            'ca04_timing': 'CA04 case calls b1c28 at 1d260, then branches to common marker writer; current CA04 cannot supply its own 1 to b1784 earlier in that call',
            'guard_requirement': 'a preexisting 1 from an earlier non-CA06 event or another writer is required for the short b1788 NE branch; current CA04 sets 1 only after b1c28 returns',
            'limits': 'exact-literal LDR census excludes computed aliases and other stages; previous event history, call returns, concurrent writes and real camera state unknown',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
