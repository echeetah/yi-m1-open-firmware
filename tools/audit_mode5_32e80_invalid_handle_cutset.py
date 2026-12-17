#!/usr/bin/env python3
"""Read-only conditional cutset for both kernel APIs in the 0x32e80 route."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'guard_caller_continuation': (0xb17f8, 0xb180c),
    'head': (0x32e80, 0x32e98),
    'tail': (0x32eb0, 0x32eb8),
    'head_wrapper': (0x350998, 0x3509a8),
    'tail_wrapper': (0x2b1bc, 0x2b1c8),
    'handle_load': (0x395ea8, 0x395eb4),
    'first_kernel_early_return': (0x198eec, 0x198f0c),
    'second_kernel_early_return': (0x198d64, 0x198d7c),
}

ANCHORS = {
    0xb17f8: ('bl', '#0x2d808'),
    0xb17fc: ('bl', '#0x32e80'),
    0xb1800: ('mov', 'r0, #1'),
    0xb1804: ('subs', 'r0, r0, #1'),
    0xb1808: ('beq', '#0xb1824'),
    0x32e80: ('str', 'lr, [sp, #-4]!'),
    0x32e84: ('ldr', 'r1, [pc, #0x948]'),
    0x32e88: ('bl', '#0x350998'),
    0x32e8c: ('bl', '#0x198eec'),
    0x32e90: ('bl', '#0x808cc'),
    0x32e94: ('bl', '#0x33c44'),
    0x32eb0: ('ldr', 'r1, [pc, #0x91c]'),
    0x32eb4: ('b', '#0x2b1bc'),
    0x350998: ('str', 'lr, [sp, #-4]!'),
    0x35099c: ('mvn', 'r2, #0'),
    0x3509a0: ('bl', '#0x395ea8'),
    0x3509a4: ('pop', '{pc}'),
    0x395ea8: ('ldr', 'r0, [r1]'),
    0x395eac: ('mov', 'r1, #1'),
    0x395eb0: ('mov', 'pc, lr'),
    0x2b1bc: ('bl', '#0x395ea8'),
    0x2b1c0: ('pop', '{lr}'),
    0x2b1c4: ('b', '#0x198d64'),
    0x198eec: ('push', '{r1, r4, r5, r6, r7, sl, lr}'),
    0x198ef0: ('mov', 'r3, r0'),
    0x198ef4: ('mov', 'r0, #0'),
    0x198ef8: ('str', 'r0, [sp]'),
    0x198efc: ('sub', 'r0, r3, #1'),
    0x198f00: ('cmp', 'r0, #0x1f4'),
    0x198f04: ('mvnhs', 'r0, #0x11'),
    0x198f08: ('pophs', '{r1, r4, r5, r6, r7, sl, pc}'),
    0x198d64: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x198d68: ('mov', 'r6, r1'),
    0x198d6c: ('sub', 'r1, r0, #1'),
    0x198d70: ('cmp', 'r1, #0x1f4'),
    0x198d74: ('mvnhs', 'r0, #0x11'),
    0x198d78: ('pophs', '{r4, r5, r6, r7, sl, pc}'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    windows = {name: im.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(row['vma'], 16): row for group in windows.values() for row in group}
    for address, expected in ANCHORS.items():
        row = rows[address]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
    assert rows[0x32e84]['literal']['u32'] == '0xc140e47c'
    assert rows[0x32eb0]['literal']['u32'] == '0xc140e47c'
    predecessor = Path(__file__).resolve().parent.parent / 'evidence/mode5-808cc-predicate-witness-214-v2.json'
    prior = json.loads(predecessor.read_text())
    assert prior['asserted_instruction_count'] == 70
    evidence = {
        'scope': 'only selected handle=0 at two reads in 32e80; not boot reachability',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_214_evidence_sha256': sha(predecessor.read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'conditional_state': {
            'word_c140e47c_at_first_read': 0,
            'word_c140e47c_at_second_read': 0,
            'first_kernel_effect': '198eec returns at 198f08 after one stack store; no global store or nested call reached',
            'second_kernel_effect': '198d64 returns at 198d78; no global store or nested call reached',
            'caller_effect': 'b1800 overwrites 32e80 return with 1 before b1804, so early kernel error does not by itself block this caller branch',
        },
        'limits': [
            'The handle value is not measured on camera and may change between the two reads.',
            'Earlier 808cc callees, other 32e80 callees, IRQ/DMA and later b1940 state are outside this cutset.',
            'Valid handles 1..500 follow deeper code; this finding does not apply to them.',
            'No NVRAM provenance or actual mode-5 execution is proved.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS), 'handle': 0}))


if __name__ == '__main__':
    main()
