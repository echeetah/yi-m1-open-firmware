#!/usr/bin/env python3
"""Read-only output-pointer audit for four 7fe28 calls in 808cc/80534."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'callee_prefix': (0x7fe28, 0x7fe4c),
    'callee_cases': (0x7fe60, 0x80090),
    'callee_scalar_helper': (0x7fe00, 0x7fe28),
    '80534_call_one': (0x80570, 0x80590),
    '80534_call_two': (0x8061c, 0x8063c),
    '80534_call_three': (0x80730, 0x80750),
    '808cc_call': (0x8097c, 0x809a0),
}

ANCHORS = {
    0x7fe28: ('push', '{r4, r5, r8, lr}'),
    0x7fe2c: ('ldr', 'ip, [sp, #0x10]'),
    0x7fe30: ('ldr', 'r4, [sp, #0x14]'),
    0x7fe38: ('cmp', 'r0, #0x13'),
    0x7fe3c: ('bhi', '#0x80070'),
    0x7fe40: ('add', 'r8, pc, #4'),
    0x7fe44: ('ldrb', 'r8, [r8, r0]'),
    0x7fe48: ('add', 'pc, pc, r8, lsl #2'),
    0x8007c: ('strh', 'r2, [ip]'),
    0x80080: ('mov', 'r0, r1'),
    0x80084: ('bl', '#0x7fe00'),
    0x80088: ('strh', 'r0, [r4]'),
    0x8008c: ('pop', '{r4, r5, r8, pc}'),
    0x7fe00: ('subs', 'r0, r0, #2'),
    0x7fe24: ('bx', 'lr'),
    0x80570: ('add', 'r2, sp, #0x1a'),
    0x80574: ('add', 'r1, sp, #0x18'),
    0x80578: ('stm', 'sp, {r1, r2}'),
    0x8057c: ('add', 'r3, sp, #0x16'),
    0x8058c: ('bl', '#0x7fe28'),
    0x8061c: ('add', 'r2, sp, #0xe'),
    0x80620: ('add', 'r1, sp, #0xc'),
    0x80624: ('stm', 'sp, {r1, r2}'),
    0x80628: ('add', 'r3, sp, #0xa'),
    0x80638: ('bl', '#0x7fe28'),
    0x80730: ('add', 'r2, sp, #0x14'),
    0x80734: ('add', 'r1, sp, #0x12'),
    0x80738: ('stm', 'sp, {r1, r2}'),
    0x8073c: ('add', 'r3, sp, #0x10'),
    0x8074c: ('bl', '#0x7fe28'),
    0x8097c: ('add', 'r1, sp, #0xe'),
    0x80984: ('add', 'r0, sp, #0xc'),
    0x80988: ('stm', 'sp, {r0, r1}'),
    0x8098c: ('add', 'r3, sp, #0xa'),
    0x8099c: ('bl', '#0x7fe28'),
}

CALLSITE_STACK_OFFSETS = {
    '80534_call_one': {'r3': 0x16, 'ip': 0x18, 'r4': 0x1a},
    '80534_call_two': {'r3': 0x0a, 'ip': 0x0c, 'r4': 0x0e},
    '80534_call_three': {'r3': 0x10, 'ip': 0x12, 'r4': 0x14},
    '808cc_call': {'r3': 0x0a, 'ip': 0x0c, 'r4': 0x0e},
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
    table = im.read(0x7fe4c, 20)
    targets = [0x7fe50 + 4 * value for value in table]
    assert len(targets) == 20
    assert all(0x7fe60 <= target <= 0x80070 and target % 4 == 0 for target in targets)
    executable = windows['callee_prefix'] + windows['callee_cases']
    stores = [row for row in executable if row['mnemonic'].startswith(('str', 'stm'))]
    assert len(stores) == 30
    assert all(row['mnemonic'].startswith('strh') and
               row['operands'].endswith(('[r3]', '[ip]', '[r4]')) for row in stores)
    assert sum(row['operands'].endswith('[r3]') for row in stores) == 28
    assert sum(row['operands'].endswith('[ip]') for row in stores) == 1
    assert sum(row['operands'].endswith('[r4]') for row in stores) == 1
    writes_to_pointer_regs = {register: [(row['vma'], row['mnemonic'], row['operands'])
                                          for row in executable
                                          if row['operands'].startswith(register + ',')]
                              for register in ('r3', 'ip', 'r4')}
    assert writes_to_pointer_regs == {
        'r3': [],
        'ip': [('0x0007fe2c', 'ldr', 'ip, [sp, #0x10]')],
        'r4': [('0x0007fe30', 'ldr', 'r4, [sp, #0x14]')],
    }
    assert all(not row['mnemonic'].startswith(('str', 'stm', 'bl'))
               for row in windows['callee_scalar_helper'])
    assert all(not row['operands'].startswith(('r3,', 'ip,', 'r4,'))
               for row in windows['callee_scalar_helper'])
    evidence = {
        'scope': 'four selected direct 7fe28 calls; normal control flow and non-aliased stack',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'windows': windows,
        'jump_table_bytes_hex': table.hex(),
        'jump_table_targets': [f'0x{target:08x}' for target in targets],
        'executable_store_count': len(stores),
        'executable_stores': stores,
        'pointer_register_writes': writes_to_pointer_regs,
        'caller_stack_offsets': CALLSITE_STACK_OFFSETS,
        'deduction': 'r3 is incoming, ip/r4 come from two stack arguments after a 16-byte callee push; all three point to each callsite caller-local stack slots',
        'limits': [
            'This covers four selected callsites, not all callers of 7fe28.',
            'A pathological runtime stack pointer alias with c1401178 is not excluded by saved code alone.',
            'Other callees of 80534/808cc and asynchronous writers remain unclassified.',
            'No camera execution or NVRAM carrier is established.',
        ],
    }
    output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'anchors': len(ANCHORS),
                      'stores': len(stores), 'callsites': len(CALLSITE_STACK_OFFSETS)}))


if __name__ == '__main__':
    main()
