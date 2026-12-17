#!/usr/bin/env python3
"""Audit the value-1 store after 5650 on the selected pre-shadow-copy path.

Only saved firmware bytes are decoded. The alias witness is conditional and
does not assert that the required runtime pointer is ever installed.
"""

import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0xdbb4: ('bl', '#0x191b78'),
    0xdbb8: ('bl', '#0xf5508'),
    0x191bc8: ('stm', 'r0, {r1, r2, r3}'),
    0x191bcc: ('bl', '#0xfa60'),
    0x191bd0: ('strh', 'r0, [sp, #0x1c]'),
    0x191bd4: ('mov', 'r0, #5'),
    0x191bd8: ('bl', '#0x55b0'),
    0x55b0: ('push', '{r4, r5, r6, r7, lr}'),
    0x55b4: ('ldr', 'r4, [pc, #0x240]'),
    0x55b8: ('mov', 'r5, r0'),
    0x55bc: ('bl', '#0x14b730'),
    0x55c4: ('bl', '#0x586c'),
    0x55c8: ('cmp', 'r5, #8'),
    0x55cc: ('bhs', '#0x5614'),
    0x55d4: ('ldrne', 'r1, [r6]'),
    0x55d8: ('cmpne', 'r1, #0'),
    0x55e0: ('cmp', 'r1, #0x1000000'),
    0x55e8: ('ldrb', 'r0, [r6, #0xd]'),
    0x55f0: ('ldrbne', 'r2, [r6, #0xc]'),
    0x55f4: ('cmpne', 'r2, #1'),
    0x55f8: ('beq', '#0x5614'),
    0x55fc: ('bl', '#0x583c'),
    0x5600: ('beq', '#0x5618'),
    0x5604: ('ldr', 'r3, [r6, #8]'),
    0x5608: ('sub', 'r3, r3, #1'),
    0x560c: ('cmp', 'r3, #0x6e'),
    0x5610: ('blo', '#0x5618'),
    0x5618: ('ldr', 'r3, [r4, #0x34]'),
    0x561c: ('add', 'ip, r3, r5, lsl #4'),
    0x5620: ('ldr', 'ip, [ip, #8]'),
    0x5624: ('cmp', 'ip, #0'),
    0x5628: ('movne', 'r0, #3'),
    0x562c: ('popne', '{r4, r5, r6, r7, pc}'),
    0x5650: ('str', 'r1, [r3, r5, lsl #4]'),
    0x5654: ('bl', '#0x5384'),
    0x565c: ('ldr', 'r0, [r6, #4]'),
    0x5664: ('str', 'r0, [r2, r5, lsl #2]'),
    0x5668: ('bl', '#0x5848'),
    0x567c: ('str', 'r0, [r4]'),
    0x5680: ('mov', 'r0, r5'),
    0x5684: ('bl', '#0x5770'),
    0x568c: ('bl', '#0x5394'),
    0x5690: ('ldr', 'r1, [r4, #0x34]'),
    0x5694: ('add', 'r0, r1, r5, lsl #4'),
    0x5698: ('mov', 'r1, #1'),
    0x569c: ('str', 'r1, [r0, #8]'),
    0x56a4: ('pop', '{r4, r5, r6, r7, pc}'),
    0x5770: ('push', '{r4, r5, lr}'),
    0x5774: ('ldr', 'r4, [pc, #0x84]'),
    0x5778: ('bl', '#0xfa84'),
    0x577c: ('moveq', 'r0, #5'),
    0x5780: ('popeq', '{r4, r5, pc}'),
    0x5784: ('cmp', 'r5, #8'),
    0x578c: ('pophs', '{r4, r5, pc}'),
    0x5794: ('ldr', 'r1, [r4]'),
    0x5798: ('mov', 'r2, #1'),
    0x579c: ('mvn', 'r2, r2, lsl r5'),
    0x57a0: ('str', 'r2, [r1, #4]'),
    0x57ac: ('pop', '{r4, r5, pc}'),
    0xfa84: ('str', 'lr, [sp, #-4]!'),
    0xfa8c: ('bl', '#0x14dea4'),
    0xfa90: ('pop', '{pc}'),
    0x14dea4: ('ldr', 'r0, [r4]'),
    0x14dea8: ('cmp', 'r0, #0'),
    0x14deac: ('mov', 'pc, lr'),
    0x54f0: ('ldr', 'r4, [pc, #0x308]'),
    0x54fc: ('add', 'r5, r4, #0x30'),
    0x5504: ('bl', '#0x5aac'),
    0x5aac: ('ldr', 'r3, [pc, #0x40]'),
    0x5abc: ('stm', 'r0, {r3, ip}'),
    0x5ac4: ('add', 'r3, r3, #0x80'),
    0x5ad8: ('stm', 'r1, {r3, ip}'),
}

LITERALS = {
    0x55b4: 0xc14de438,
    0x5774: 0xc14de43c,
    0x54f0: 0xc14de43c,
    0x5aac: 0x22810000,
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row)
        rows.append(row)
    for address, expected in LITERALS.items():
        row = im.disasm(address, address + 4)[0]
        assert int(row['literal']['u32'], 16) == expected, (hex(address), row)
    assert 0xc14de438 + 0x34 == 0xc14de46c
    assert 0xc14de43c + 0x30 == 0xc14de46c
    assert 5 * 16 + 8 == 0x58
    alias_pointer = 0x5ffe01cc - 0x58
    assert alias_pointer == 0x5ffe0174
    assert alias_pointer + 0x50 == 0x5ffe01c4
    assert 0x22810000 + 0x58 == 0x22810058
    assert 0x22810080 + 4 == 0x22810084
    guards = {
        'ready_pointer_nonzero': 0x22810080 != 0,
        'index_below_eight': 5 < 8,
        'packet_word_nonzero': 0x00b71b00 != 0,
        'packet_word_below_limit': 0x00b71b00 < 0x01000000,
        'packet_byte_c_not_one': 0 != 1,
        'packet_byte_d_not_one': 0 != 1,
        'packet_callback_nonzero': 0x191b70 != 0,
        'packet_count_in_range': 0x1d - 1 < 0x6e,
        'nested_ready_pointer_nonzero': 0x22810080 != 0,
    }
    assert all(guards.values())
    assert (~(1 << 5)) & 0xffffffff == 0xffffffdf
    direct_store_sites = [int(x['vma'], 16) for x in im.disasm(0x5650, 0x56a0)
                          if x['mnemonic'].startswith(('str', 'stm'))]
    assert direct_store_sites == [0x5650, 0x5664, 0x567c, 0x569c]
    assert 0xc14de438 + 0x14 + 5*4 == 0xc14de460
    for start, end in [(0x5384, 0x5394), (0x5394, 0x53ac), (0x5848, 0x5854),
                       (0x14dea4, 0x14deb0)]:
        assert not [x for x in im.disasm(start, end)
                    if x['mnemonic'].startswith(('str', 'stm', 'push'))]
    predecessor = Path(__file__).resolve().parents[1] / 'evidence/mode5-precopy-timer-alias-221-v3.json'
    boot_order = Path(__file__).resolve().parents[1] / 'evidence/mode5-timer-init-boot-order-222.json'
    assert predecessor.exists() and boot_order.exists()
    evidence = {
        'scope': 'selected dbb4->191b78->55b0 conditional late word-one store; static witness, no runtime reachability claim',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_221_sha256': sha(predecessor.read_bytes()),
        'boot_order_222_sha256': sha(boot_order.read_bytes()),
        'anchors': rows,
        'literals': {f'0x{a:08x}': f'0x{v:08x}' for a, v in LITERALS.items()},
        'selected_packet_from_221': {'word_0': '0x00b71b00', 'word_4': '0x00191b70',
                                      'word_8': '0x0000001d', 'bytes_c_d': '00 00'},
        'conditional_guard_evaluation': guards,
        'direct_store_sites_5650_to_569c': [f'0x{a:08x}' for a in direct_store_sites],
        'late_store': {'site': '0x0000569c', 'source_value': 1,
                       'runtime_pointer_slot': '0xc14de46c',
                       'address_formula': '[c14de46c] + 0x58',
                       'pointer_required_for_shadow_word': f'0x{alias_pointer:08x}',
                       'shadow_word': '0x5ffe01cc',
                       'guard': 'first [pointer+0x58] read at 5620 must be zero; no intervening alias changes to pointer/slot'},
        'coherent_conditional_state': {
            '[c14de43c]': '0x22810080',
            '[c14de46c]': f'0x{alias_pointer:08x}',
            '[0x5ffe01cc]': '0x00000000 before 5620',
            '5650_write': '0xb71b0050 to 0x5ffe01c4',
            '5770_write': '0xffffffdf to 0x22810084',
            '569c_write': '0x00000001 to 0x5ffe01cc',
            'unproven_precondition': 'some prior writer changes c14de46c from initialized 0x22810000 to 0x5ffe0174',
        },
        'normal_initializer': {
            '5aac_initial_c14de46c': '0x22810000',
            '5ad8_initial_c14de43c': '0x22810080',
            '569c_address_if_pointer_unchanged': '0x22810058',
        },
        'limits': [
            'The required pointer mutation has not been found and may never happen in real boot.',
            'This is a static conditional alias to RAM shadow, not proof of a persistent carrier or a physical write.',
            'Other callers, asynchronous writers, indirect aliases, and controller side effects remain outside scope.',
            'No firmware or camera code was executed.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'late_store': '0x569c',
                      'conditional_alias_pointer': f'0x{alias_pointer:08x}'}))


if __name__ == '__main__':
    main()
