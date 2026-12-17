#!/usr/bin/env python3
"""Trace fixed a4f1c(0, 0x15000003) through its table and byte writer."""

import hashlib
import json
from pathlib import Path
import struct
import sys

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    windows = {
        'caller': im.disasm(0xb16ec, 0xb1708),
        'property_front': im.disasm(0xa4f1c, 0xa4fb4),
        'property_tail': im.disasm(0xa5040, 0xa5070),
        'flag_test': im.disasm(0x33f78, 0x33f84),
        'pass_value_on_stack': im.disasm(0x112418, 0x112424),
        'operation': im.disasm(0xa4da4, 0xa4dd0),
        'operation_group1': im.disasm(0xa4dec, 0xa4dfc),
        'operation_return': im.disasm(0xa4eec, 0xa4f1c),
        'operation_init': im.disasm(0x356948, 0x356954),
        'variant_switch': im.disasm(0xa4a78, 0xa4adc),
        'variant_body': im.disasm(0xa4954, 0xa49b8),
        'variant_case1': im.disasm(0xa4a28, 0xa4a48),
        'variant_exit': im.disasm(0xe2e8, 0xe2f0),
        'register_shuffle': im.disasm(0x10ee74, 0x10ee84),
        'register_shuffle_tail': im.disasm(0x3fee58, 0x3fee64),
        'descriptor_loop': im.disasm(0xa484c, 0xa4868),
        'descriptor_step': im.disasm(0xab49c, 0xab4dc),
        'descriptor_exit': im.disasm(0xa459c, 0xa45a4),
        'post_call_gate': im.disasm(0x7555c, 0x75568),
        'common_return': im.disasm(0x1bf5c, 0x1bf64),
    }
    rows = {int(r['vma'], 16): r for group in windows.values() for r in group}
    expected = {
        0xb16f8: ('ldr', 'r1, [pc, #0x768]'),
        0xb16fc: ('mov', 'r0, #0'),
        0xb1700: ('bl', '#0xa4f1c'),
        0xa4f24: ('mov', 'r5, r0'),
        0xa4f2c: ('bl', '#0x33f78'),
        0xa4f30: ('popeq', '{r1, r4, r5, r6, pc}'),
        0xa4f38: ('bic', 'ip, r1, #0xff000000'),
        0xa4f44: ('lsr', 'r2, r0, #0x1c'),
        0xa4f78: ('ldr', 'r0, [pc, #0xbc]'),
        0xa4f80: ('addeq', 'r0, r0, #4'),
        0xa4f84: ('ldreq', 'r6, [r0, r2, lsl #2]'),
        0xa5048: ('cmp', 'r6, #0'),
        0xa5050: ('ldr', 'r0, [r6, ip, lsl #2]'),
        0xa5058: ('bl', '#0x112418'),
        0xa505c: ('bl', '#0xa4da4'),
        0xa5064: ('bl', '#0x7555c'),
        0xa5068: ('blne', '#0x2ff18'),
        0xa506c: ('b', '#0x1bf5c'),
        0x33f78: ('cmp', 'r0, #1'),
        0x112418: ('str', 'r0, [sp]'),
        0x11241c: ('mov', 'r0, r5'),
        0xa4dac: ('bl', '#0x356948'),
        0xa4dbc: ('beq', '#0xa4dec'),
        0xa4df4: ('bl', '#0xa4a78'),
        0x356948: ('mov', 'r4, #0'),
        0x35694c: ('mov', 'r7, r4'),
        0xa4a7c: ('mov', 'r4, #0'),
        0xa4a8c: ('bls', '#0xa4ac8'),
        0xa4ac8: ('cmp', 'r1, #8'),
        0xa4ad0: ('bl', '#0xa4954'),
        0xa4ad4: ('b', '#0xe2e8'),
        0xa4964: ('ldr', 'r0, [r7, r6, lsl #2]'),
        0xa4978: ('bl', '#0xa4364'),
        0xa497c: ('str', 'r0, [r7, r6, lsl #2]'),
        0xa49a0: ('subs', 'r1, r6, #4'),
        0xa49ac: ('add', 'r2, pc, #4'),
        0xa49b0: ('ldrb', 'r2, [r2, r1]'),
        0xa49b4: ('add', 'pc, pc, r2, lsl #2'),
        0xa4a28: ('bl', '#0x10ee74'),
        0xa4a2c: ('bl', '#0xa484c'),
        0xa4a3c: ('cmp', 'r4, #0'),
        0x10ee7c: ('bl', '#0x3fee58'),
        0x3fee58: ('mov', 'r2, r0'),
        0x3fee5c: ('mov', 'r0, r4'),
        0xa4854: ('ldr', 'r4, [pc, #0x794]'),
        0xa4858: ('bl', '#0xab49c'),
        0xa4860: ('blo', '#0xa4854'),
        0xab49c: ('ldr', 'ip, [r4, r3, lsl #4]!'),
        0xab4a0: ('tst', 'r1, ip'),
        0xab4a4: ('ldrne', 'r5, [r4, #8]'),
        0xab4d0: ('strbeq', 'ip, [r5]'),
        0xab4d4: ('add', 'r3, r3, #1'),
        0x7555c: ('cmp', 'r5, #0'),
        0x1bf5c: ('mov', 'r0, r4'),
    }
    for address, want in expected.items():
        got = rows[address]
        assert (got['mnemonic'], got['operands']) == want, (hex(address), got, want)
    assert rows[0xb16f8]['literal']['u32'] == '0x15000003'
    assert rows[0xa4f78]['literal']['u32'] == '0xc09b34d8'
    assert rows[0xa4854]['literal']['u32'] == '0x00530364'
    sections = {s['name']: s for s in im.manifest['sections']}
    root = Path(__file__).resolve().parents[1]
    data = (root / 'derived/trusted/data.decompressed').read_bytes()
    rodata = (root / 'derived/trusted/rodata.decompressed').read_bytes()
    code = (root / 'derived/trusted/text.decompressed').read_bytes()
    assert hashlib.sha256(data).hexdigest() == sections['.data']['output_sha256']
    assert hashlib.sha256(rodata).hexdigest() == sections['.rodata']['output_sha256']
    assert hashlib.sha256(code).hexdigest() == sections['.text']['output_sha256']

    def word(buf, base, address):
        return struct.unpack_from('<I', buf, address - base)[0]

    group = (0x15000003 >> 24) & 0xf
    element = 0x15000003 & 0x00ffffff
    table_slot = 0xc09b34d8 + 4 + 4 * group
    assert (group, element, table_slot) == (5, 3, 0xc09b34f0)
    table = word(data, sections['.data']['vma'], table_slot)
    mask = word(rodata, sections['.rodata']['vma'], table + 4 * element)
    assert (table, mask) == (0x53049c, 0x0e000000)
    index = group - 4
    jump_byte = code[0xa49b8 - sections['.text']['vma'] + index]
    jump_target = 0xa49bc + 4 * jump_byte
    assert (index, jump_byte, jump_target) == (1, 0x1b, 0xa4a28)
    descriptors = []
    for i in range(4):
        a = 0x530364 + 16 * i
        descriptors.append({'index': i, 'mask': hex(word(rodata, sections['.rodata']['vma'], a)),
                            'shift': word(rodata, sections['.rodata']['vma'], a + 4),
                            'destination': hex(word(rodata, sections['.rodata']['vma'], a + 8))})
    assert [int(d['mask'], 16) & mask for d in descriptors] == [0, 0, 0x0e000000, 0]
    assert descriptors[2]['destination'] == '0xc14e11b7'
    result = {
        'scope': 'fixed call a4f1c(0,0x15000003) from b16ec; normal-return, saved static tables',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256((out.parent / 'mode5-late-guard-b16ec-270.json').read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'table_slot': hex(table_slot), 'saved_table_value': hex(table), 'selected_mask': hex(mask),
        'jump_index': index, 'jump_byte': hex(jump_byte), 'jump_target': hex(jump_target),
        'descriptors': descriptors, 'windows': windows,
        'derived': {
            'early_return': 'if signed byte [c14c76cb]==1, a4f30 returns without entering table path',
            'setter': 'otherwise fixed r0=0 selects a4a78 BLS -> a4954; return value -1 is not proof of no side effects',
            'potential_init': 'if [c14107f0]==0, a4978 calls a4364 and a497c writes slot; transitive init effects not closed',
            'known_nonzero_slot': 'if [c14107f0]!=0 and saved tables unchanged, case1 goes a4a28 -> a484c -> ab49c; only descriptor index2 matches mask and directly writes byte c14e11b7, not c1401178',
            'limits': 'other b16ec calls, runtime table mutation, init a4364, async effects and persistence remain open',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
