#!/usr/bin/env python3
"""Byte-anchor a conditional USB MMIO event to the mode-5 PTP parser."""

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
    windows = {
        'mode_set': im.disasm(0x2fe100, 0x2fe128),
        'mode_get': im.disasm(0x2fdf70, 0x2fdf78),
        'load_word': im.disasm(0xf10c, 0xf114),
        'event_loop': im.disasm(0x2fe594, 0x2fe640),
        'controller_event': im.disasm(0x2ecc28, 0x2ecd1c),
        'queued_event': im.disasm(0x2ec4ac, 0x2ec4d8),
        'event_filter': im.disasm(0x2ecba4, 0x2ecc28),
        'event_translate': im.disasm(0x42cbbc, 0x42cc54),
        'mode_dispatch': im.disasm(0x2fe258, 0x2fe2a4),
        'parser_handoff': im.disasm(0x30417c, 0x3041bc),
    }
    rows = {int(x['vma'], 16): x for w in windows.values() for x in w}
    expected = {
        0x2fe104: ('mov', 'r4, r0'),
        0x2fe110: ('ldr', 'r6, [pc, #0x350]'),
        0x2fe118: ('str', 'r4, [r6]'),
        0x2fdf70: ('ldr', 'r1, [pc, #0x4f0]'),
        0x2fdf74: ('b', '#0xf10c'),
        0xf10c: ('ldr', 'r0, [r1]'),
        0x2fe5a0: ('bl', '#0x2fdf70'),
        0x2fe5a4: ('mov', 'r4, r0'),
        0x2fe5bc: ('bl', '#0x42cbbc'),
        0x2fe5c0: ('mov', 'r5, r0'),
        0x2fe5c8: ('bl', '#0x3eafe4'),
        0x2fe5d0: ('beq', '#0x2fe694'),
        0x2fe5d4: ('subs', 'r0, r5, #1'),
        0x2fe5e4: ('ldrb', 'r1, [r1, r0]'),
        0x2fe5e8: ('add', 'pc, pc, r1, lsl #2'),
        0x2fe62c: ('mov', 'r0, r4'),
        0x2fe630: ('bl', '#0x2fe258'),
        0x2ecc2c: ('ldr', 'r5, [pc, #0x8e0]'),
        0x2ecc6c: ('ldr', 'r0, [r5, #0x2c]'),
        0x2ecc70: ('tst', 'r0, #2'),
        0x2ecc74: ('beq', '#0x2ecc98'),
        0x2ecc9c: ('tst', 'r0, #4'),
        0x2ecca0: ('beq', '#0x2eccb8'),
        0x2eccf4: ('ldr', 'r0, [r5, #0x28]'),
        0x2eccf8: ('tst', 'r0, #0xff'),
        0x2eccfc: ('movne', 'r0, #0x12'),
        0x2ecd00: ('popne', '{r4, r5, r6, pc}'),
        0x2ecbac: ('bl', '#0x2ecc28'),
        0x2ecbb8: ('mov', 'r4, r0'),
        0x2ecbcc: ('cmp', 'r4, #0x10'),
        0x2ecbd0: ('bne', '#0x2ecbfc'),
        0x2ecc20: ('mov', 'r0, r4'),
        0x2ec4b0: ('ldrb', 'r2, [r1, #0xc]'),
        0x2ec4b4: ('mov', 'r0, #0x10'),
        0x2ec4bc: ('bxne', 'lr'),
        0x2ec4c4: ('cmp', 'r2, #0'),
        0x2ec4c8: ('ldrgt', 'r0, [r1, r2, lsl #2]'),
        0x42cbc4: ('ldr', 'r0, [r1]'),
        0x42cbd0: ('beq', '#0x42cc4c'),
        0x42cbd4: ('bl', '#0x2ec4ac'),
        0x42cbe0: ('bne', '#0x42cbf0'),
        0x42cbe4: ('bl', '#0x2ecba4'),
        0x42cbf0: ('subs', 'r0, r4, #0x10'),
        0x42cbf4: ('subs', 'r0, r0, #2'),
        0x42cbfc: ('ldrbls', 'r4, [r4, r0]'),
        0x42cc40: ('bl', '#0x2ec914'),
        0x42cc48: ('moveq', 'r4, #9'),
        0x42cc4c: ('mov', 'r0, r4'),
        0x2fe26c: ('subs', 'r1, r4, #4'),
        0x2fe274: ('cmp', 'r1, #1'),
        0x2fe278: ('beq', '#0x2fe290'),
        0x2fe290: ('mov', 'r0, #5'),
        0x2fe294: ('bl', '#0x3040dc'),
        0x30418c: ('bl', '#0x3eaed0'),
        0x3041b4: ('bl', '#0x30333c'),
    }
    for a, want in expected.items():
        got = rows[a]
        assert (got['mnemonic'], got['operands']) == want, (hex(a), got, want)
    literals = {
        0x2fe110: 0xc1461854,
        0x2fdf70: 0xc1461854,
        0x2ecc2c: 0x21000120,
        0x2ec4ac: 0xc14615dc,
        0x42cbc0: 0xc0a00ed0,
        0x42cbf8: 0x91a4fb,
    }
    for a, value in literals.items():
        assert int(rows[a]['literal']['u32'], 16) == value, hex(a)
    # The normalization table is indexed by raw event 0x10..0x12.
    event_bytes = im.read(0x91a50b, 3)
    assert event_bytes == bytes([0, 1, 2])
    # r5=2 -> index 1 -> table byte 0x0b -> PC(2fe5e8)=2fe5f0 + 4*0x0b.
    switch_bytes = im.read(0x2fe5ec, 7)
    assert switch_bytes == bytes.fromhex('020b14191c0101')
    assert 0x2fe5f0 + 4 * switch_bytes[1] == 0x2fe61c
    assert 0x91a4fb + 0x12 == 0x91a50d and event_bytes[2] == 2
    prior = out.parent / 'mode5-ptp-bulk-parser-182.json'
    assert prior.exists()
    result = {
        'scope': 'conditional static MMIO event to mode-5 PTP receive; no live USB transaction',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_ptp_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'asserted_literals': {f'0x{a:08x}': f'0x{v:08x}' for a, v in literals.items()},
        'event_normalization_table': im.span(0x91a50b, 3),
        'event_switch_table': im.span(0x2fe5ec, 7),
        'windows': windows,
        'derived_conditional': {
            'mode': '2fe100 stores request 5 at c1461854; 2fe594 loads same word via 2fdf70 into r4',
            'controller': 'with enabled event source, a default 10h from 2ec4ac triggers 2ecba4; if earlier controller branches allow 2eccf4 and low byte of MMIO 21000148 is nonzero, 2eccfc returns raw event 12h',
            'normalize': '2ecba4 preserves raw 12h; 42cbbc table maps raw 12h to normalized event 2 unless 2ec914 returns -1',
            'dispatch': 'event 2 selects 2fe61c; with saved mode 5, 2fe258 calls 3040dc, which can reach 30333c parser after receive checks',
            'limits': 'MMIO state, event-loop gates, endpoint mapping row1+8, successful reads and cold-boot preference are unmeasured',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
