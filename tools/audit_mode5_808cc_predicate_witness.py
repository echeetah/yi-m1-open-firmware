#!/usr/bin/env python3
"""Read-only coherent local witness through 808cc -> 33c44 -> 2d398."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'guard_order': (0x32e90, 0x32ea4),
    'threshold_entry': (0x80a80, 0x80aa0),
    'threshold_branch': (0x80ab8, 0x80af0),
    'zero_route': (0x80bcc, 0x80c68),
    'shared_flag_api': (0x18b70, 0x18b80),
    'flag_wrapper': (0x86160, 0x86168),
    'state_reader': (0x2ac58, 0x2ac60),
    'later_predicate': (0x19c5c, 0x19c94),
    'later_fixed_arguments': (0x1a384, 0x1a390),
    'later_state_wrapper': (0x86478, 0x86490),
    'mode_reader_prefix': (0x1b264, 0x1b294),
    'mode_reader_entry': (0x28ff4, 0x29000),
    'next_return': (0x33c44, 0x33c5c),
}

ANCHORS = {
    0x32e90: ('bl', '#0x808cc'),
    0x32e94: ('bl', '#0x33c44'),
    0x32e98: ('bl', '#0x2d398'),
    0x32e9c: ('cmp', 'r0, #0'),
    0x32ea0: ('bne', '#0x32eb0'),
    0x80a80: ('ldr', 'r1, [pc, #0x244]'),
    0x80a88: ('ldr', 'r0, [r1]'),
    0x80a8c: ('ldr', 'r1, [pc, #0x23c]'),
    0x80a90: ('cmp', 'r0, r1'),
    0x80a94: ('beq', '#0x80ab8'),
    0x80ab8: ('ldr', 'r2, [pc, #0x21c]'),
    0x80abc: ('ldrsb', 'r1, [r2]'),
    0x80ac0: ('cmp', 'r1, #0'),
    0x80ac4: ('subne', 'r1, r1, #3'),
    0x80ac8: ('cmpne', 'r1, #1'),
    0x80acc: ('bhi', '#0x80ae0'),
    0x80ae0: ('ldr', 'r1, [pc, #0x1e8]'),
    0x80ae4: ('cmp', 'r0, r1'),
    0x80ae8: ('bge', '#0x80bcc'),
    0x80bcc: ('mov', 'r5, #0'),
    0x80bd0: ('mov', 'r6, r5'),
    0x80bd4: ('mov', 'r7, #0'),
    0x80bd8: ('bl', '#0xa1acc'),
    0x80bdc: ('cmp', 'r0, #1'),
    0x80be0: ('bne', '#0x80c04'),
    0x80c04: ('mov', 'r1, #0'),
    0x80c08: ('mov', 'r0, r1'),
    0x80c0c: ('bl', '#0x2ac58'),
    0x80c10: ('cmp', 'r0, #0'),
    0x80c14: ('bne', '#0x80c50'),
    0x80c18: ('mov', 'r1, r7'),
    0x80c1c: ('mov', 'r0, #1'),
    0x80c20: ('bl', '#0x86160'),
    0x80c24: ('mov', 'r0, #1'),
    0x80c28: ('bl', '#0x19c5c'),
    0x80c2c: ('cmp', 'r0, #1'),
    0x80c30: ('bne', '#0x80c48'),
    0x80c48: ('ldr', 'r0, [pc, #0x38]'),
    0x80c4c: ('str', 'r5, [r0, #0x30]'),
    0x80c50: ('cmp', 'r6, #0'),
    0x80c54: ('ldreq', 'r1, [pc, #0x60]'),
    0x80c58: ('moveq', 'r0, #1'),
    0x80c5c: ('strbeq', 'r0, [r1]'),
    0x2ac58: ('ldr', 'r2, [pc, #0x580]'),
    0x2ac5c: ('b', '#0x18b70'),
    0x86160: ('ldr', 'r2, [pc, #0x958]'),
    0x86164: ('b', '#0x18b70'),
    0x18b70: ('cmp', 'r0, #1'),
    0x18b74: ('streq', 'r1, [r2]'),
    0x18b78: ('ldr', 'r0, [r2]'),
    0x19c5c: ('push', '{r4, lr}'),
    0x19c60: ('bl', '#0x28ff4'),
    0x19c64: ('bl', '#0x1b264'),
    0x19c68: ('cmp', 'r0, #0x1c'),
    0x19c6c: ('moveq', 'r4, #1'),
    0x19c70: ('bl', '#0x1a384'),
    0x19c74: ('bl', '#0x86478'),
    0x19c78: ('cmp', 'r0, #0'),
    0x19c7c: ('beq', '#0x19c90'),
    0x19c90: ('b', '#0xe2e8'),
    0x1a384: ('mov', 'r1, #8'),
    0x1a388: ('mov', 'r0, #0'),
    0x86478: ('ldr', 'r2, [pc, #0x68c]'),
    0x8647c: ('cmp', 'r0, #1'),
    0x86480: ('bne', '#0x8648c'),
    0x8648c: ('b', '#0x18b78'),
    0x28ff4: ('mov', 'r4, #0'),
    0x28ff8: ('mov', 'r0, #1'),
    0x1b268: ('ldrb', 'r1, [r1, #0xa9]'),
    0x33c54: ('mov', 'r0, #3'),
}

LITERALS = {
    0x80a80: '0xc14093ac',
    0x80a8c: '0x000003e7',
    0x80ab8: '0xc14c76d0',
    0x80ae0: '0x000003e7',
    0x80c48: '0xc1401074',
    0x80c54: '0xc14c7dbe',
    0x2ac58: '0xc150b274',
    0x86160: '0xc150fb88',
    0x86478: '0xc150fb94',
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
    for address, expected in LITERALS.items():
        assert rows[address]['literal']['u32'] == expected
    predecessor = Path(__file__).resolve().parent.parent / 'evidence/mode5-2d398-selected-predicate-213-v3.json'
    prior = json.loads(predecessor.read_text())
    assert prior['asserted_instruction_count'] == 65
    assert prior['selected_state']['return_equation'] == 'r0 = (word[c14010a4] == 0) & (word[c150fb88] <= 1 unsigned)'
    evidence = {
        'scope': 'one coherent conditional 808cc->33c44->2d398 route; not boot reachability',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_213_evidence_sha256': sha(predecessor.read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'selected_state_at_relevant_reads': {
            'word_c14093ac': 999,
            'signed_byte_c14c76d0': 1,
            'byte_c140111d': 0,
            'word_c150b274': 0,
            'word_c150fb94': 0,
        },
        'route_effects': [
            '80a94 branches for c14093ac=999; 80acc unsigned BHI branches because signed byte 1 minus 3 is 0xfffffffe; 80ae8 reaches 80bcc',
            '80bcc/80bd0/80bd4 set r5=r6=r7=0; a1acc returns 0 so 80be0 skips nested 2d398',
            '2ac58 reads c150b274=0, allowing 80c18->86160(r0=1,r1=0) to store zero in c150fb88',
            '19c5c reads c150fb94=0 through 86478 and returns 0, so 80c30 branches to store r5=0 in c14010a4',
            '33c44 returns 3; downstream pass 213 equation then returns 1, so 32ea0 bypasses conditional c14c8df2 clear',
        ],
        'limits': [
            'Values at relevant reads are a conditional static witness, not observed initial or runtime camera state.',
            'Earlier 808cc callees and earlier/later 32e80 calls can affect preference and input RAM; they are not classified here.',
            'No NVRAM source, complete late-guard preservation, or real mode-5 execution is established.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS), 'route': 'conditional zero->one'}))


if __name__ == '__main__':
    main()
