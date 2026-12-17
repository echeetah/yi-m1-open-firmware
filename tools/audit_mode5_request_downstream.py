#!/usr/bin/env python3
"""Byte-anchor the conditional route after the preference=1 mode-5 request."""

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
        'request_wrapper': im.disasm(0xb4cf0, 0xb4d1c),
        'wrapper_zero': im.disasm(0x35057c, 0x350588),
        'wrapper_increment': im.disasm(0x3d03dc, 0x3d03ec),
        'dispatcher': im.disasm(0x2fe100, 0x2fe1c0),
        'comparison': im.disasm(0xdd0c8, 0xdd0d4),
        'backend_setup': im.disasm(0x2fe034, 0x2fe100),
        'save_mode': im.disasm(0xe144, 0xe150),
        'save_callbacks': im.disasm(0x2fe528, 0x2fe534),
        'mode5_handler': im.disasm(0x3047fc, 0x304838),
    }
    rows = {int(x['vma'], 16): x for w in windows.values() for x in w}
    expected = {
        0xb4d04: ('bl', '#0x2fe100'),
        0x35057c: ('mov', 'r1, #0'),
        0x350580: ('str', 'r1, [r2]'),
        0x3d03dc: ('ldr', 'r1, [r2]'),
        0x3d03e4: ('str', 'r1, [r2]'),
        0x2fe104: ('mov', 'r4, r0'),
        0x2fe118: ('str', 'r4, [r6]'),
        0x2fe124: ('bne', '#0x2fe148'),
        0x2fe14c: ('bl', '#0xdd0c8'),
        0x2fe150: ('bne', '#0x2fe178'),
        0x2fe154: ('bl', '#0x2fe50c'),
        0x2fe158: ('bne', '#0x2fe1a8'),
        0x2fe164: ('bl', '#0x2fe4f0'),
        0x2fe168: ('beq', '#0x2fe1a8'),
        0x2fe16c: ('bl', '#0x309f88'),
        0x2fe170: ('bne', '#0x2fe1ac'),
        0x2fe178: ('mov', 'r0, r4'),
        0x2fe17c: ('bl', '#0x2fe034'),
        0xdd0c8: ('ldr', 'r0, [r1]'),
        0xdd0cc: ('cmp', 'r0, #1'),
        0x2fe03c: ('bl', '#0x311b54'),
        0x2fe040: ('bl', '#0xe144'),
        0xe144: ('mov', 'r4, r0'),
        0x2fe044: ('bl', '#0x3eafd4'),
        0x2fe04c: ('bne', '#0x2fe0f8'),
        0x2fe064: ('bl', '#0x3eafd4'),
        0x2fe06c: ('bne', '#0x2fe0f8'),
        0x2fe07c: ('subs', 'r1, r4, #4'),
        0x2fe088: ('subs', 'r1, r1, #1'),
        0x2fe08c: ('ldreq', 'r1, [pc, #0x3f4]'),
        0x2fe0ac: ('bl', '#0x2fe528'),
        0x2fe0c4: ('bl', '#0x3eae58'),
        0x2fe0cc: ('bne', '#0x2fe0f8'),
        0x2fe0d4: ('bl', '#0x2fdf80'),
        0x2fe0e8: ('bne', '#0x2fe0fc'),
        0x2fe0f0: ('bl', '#0x3eae80'),
        0x2fe528: ('add', 'r0, sp, #8'),
        0x2fe52c: ('stm', 'r0, {r1, r2, r3}'),
        0x3047fc: ('push', '{r4, r5, r6, r7, lr}'),
    }
    for a, want in expected.items():
        got = rows[a]
        assert (got['mnemonic'], got['operands']) == want, (hex(a), got, want)
    literals = {
        0xb4cf4: 0xc1510ea8,
        0xb4cfc: 0xc1510ea4,
        0x2fe108: 0xc1461858,
        0x2fe110: 0xc1461854,
        0x2fe148: 0xc159c748,
        0x2fe08c: 0x3047fc,
    }
    for a, value in literals.items():
        assert int(rows[a]['literal']['u32'], 16) == value
    prior = out.parent / 'mode5-router-final-suffix-269.json'
    assert prior.exists()
    result = {
        'scope': 'static conditional downstream cut from b4cf0(5) to mode-5 handler pointer selection; no camera execution',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'asserted_literals': {f'0x{a:08x}': f'0x{v:08x}' for a, v in literals.items()},
        'windows': windows,
        'derived': {
            'argument': 'b4cf0 helpers 35057c and 3d03dc do not alter r0; b4d04 passes request 5 into 2fe100',
            'dispatch': '2fe100 saves request in r4 and c1461854; if u32[c159c748] != 1, dd0c8 leaves NE and dispatches at 2fe178; if == 1, additional checks may fail before dispatch',
            'setup': '2fe034 saves input 5 in r4 via e144; two calls to 3eafd4 and later checks can reject setup',
            'handler': 'only after both early checks pass, r4=5 selects literal 3047fc and 2fe528 stores it with two other function pointers on the stack',
            'proof_boundary': 'pointer selection/stack staging is not proof of callback invocation, USB enumeration or cold-boot persistence',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
