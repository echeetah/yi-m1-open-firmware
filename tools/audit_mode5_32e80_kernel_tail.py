#!/usr/bin/env python3
"""Read-only kernel-handle and direct-store audit for 32e80's two calls."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


WINDOWS = {
    'root_head': (0x32e80, 0x32e90),
    'root_tail': (0x32eb0, 0x32eb8),
    'getter_wrapper': (0x350998, 0x3509a8),
    'handle_getter': (0x395ea8, 0x395eb4),
    'tail_bridge': (0x2b1bc, 0x2b1c8),
    'kernel_198d64': (0x198d64, 0x198e70),
    'kernel_198eec': (0x198eec, 0x19907c),
    'dispatcher_pointer_flow': (0x4df4, 0x4ea0),
}

ANCHORS = {
    0x32e84: ('ldr', 'r1, [pc, #0x948]'),
    0x32e88: ('bl', '#0x350998'),
    0x32e8c: ('bl', '#0x198eec'),
    0x32eb0: ('ldr', 'r1, [pc, #0x91c]'),
    0x32eb4: ('b', '#0x2b1bc'),
    0x35099c: ('mvn', 'r2, #0'),
    0x3509a0: ('bl', '#0x395ea8'),
    0x395ea8: ('ldr', 'r0, [r1]'),
    0x395eac: ('mov', 'r1, #1'),
    0x2b1bc: ('bl', '#0x395ea8'),
    0x2b1c4: ('b', '#0x198d64'),
    0x198d6c: ('sub', 'r1, r0, #1'),
    0x198d70: ('cmp', 'r1, #0x1f4'),
    0x198d78: ('pophs', '{r4, r5, r6, r7, sl, pc}'),
    0x198d8c: ('ldr', 'r1, [pc, #0x1e4]'),
    0x198d90: ('rsb', 'r0, r0, r0, lsl #3'),
    0x198d94: ('add', 'r5, r1, r0, lsl #2'),
    0x198dc8: ('strle', 'r0, [r5, #0x14]'),
    0x198e10: ('str', 'r0, [r5, #0x14]'),
    0x198efc: ('sub', 'r0, r3, #1'),
    0x198f00: ('cmp', 'r0, #0x1f4'),
    0x198f08: ('pophs', '{r1, r4, r5, r6, r7, sl, pc}'),
    0x198f48: ('ldr', 'r5, [pc, #0x18]'),
    0x198f58: ('b', '#0x198f7c'),
    0x198f90: ('ldr', 'r1, [pc, #0x18c]'),
    0x198f94: ('rsb', 'r0, r3, r3, lsl #3'),
    0x198f98: ('add', 'r4, r1, r0, lsl #2'),
    0x198ffc: ('strge', 'r0, [r4, #0x14]'),
    0x199018: ('ldr', 'r0, [r5]'),
    0x19901c: ('str', 'r1, [r0, #0x28]'),
    0x199024: ('str', 'sp, [r0, #0x38]'),
    0x199028: ('str', 'r6, [r0, #0x3c]'),
    0x4e04: ('ldr', 'r4, [pc, #0x2d0]'),
    0x4e0c: ('str', 'r0, [r4]'),
    0x4e4c: ('ldr', 'r4, [pc, #0x288]'),
    0x4e54: ('ldr', 'r8, [r4]'),
    0x4e5c: ('str', 'r0, [r4]'),
    0x4e60: ('ldr', 'r5, [pc, #0x27c]'),
    0x4e6c: ('ldr', 'r8, [r5]'),
    0x4e8c: ('str', 'r8, [r4]'),
}

LITERALS = {
    0x32e84: '0xc140e47c',
    0x32eb0: '0xc140e47c',
    0x198d8c: '0xc15d1e50',
    0x198f48: '0xc15bc210',
    0x198f90: '0xc15d1e50',
    0x4e04: '0xc15bc210',
    0x4e4c: '0xc15bc210',
    0x4e60: '0xc15bc200',
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    groups = {name: image.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(r['vma'], 16): r for group in groups.values() for r in group}
    for addr, expected in ANCHORS.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row, expected)
    for addr, expected in LITERALS.items():
        assert rows[addr]['literal']['u32'] == expected, (hex(addr), rows[addr])
    stores_198d64 = [int(r['vma'], 16) for r in groups['kernel_198d64']
                     if r['mnemonic'].startswith(('str', 'stm'))]
    stores_198eec = [int(r['vma'], 16) for r in groups['kernel_198eec']
                     if r['mnemonic'].startswith(('str', 'stm'))]
    assert stores_198d64 == [0x198dc8, 0x198e10]
    assert stores_198eec == [0x198ef8, 0x198f64, 0x198fb0, 0x198fc4,
                             0x198ffc, 0x19901c, 0x199024, 0x199028]
    table_base = int(LITERALS[0x198d8c], 16)
    valid_handles = range(1, 501)
    table_start = table_base + 28 * min(valid_handles) + 0x14
    table_last = table_base + 28 * max(valid_handles) + 0x14
    assert not table_start <= 0xc1401178 <= table_last
    tcb_alias_bases = {f'+0x{offset:x}': f'0x{0xc1401178 - offset:08x}'
                       for offset in (0x28, 0x38, 0x3c)}
    evidence = {
        'scope': '32e80 getter and own direct stores in kernel calls 198eec/198d64, with validated handle 1..500; nested calls/IRQ excluded',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'asserted_literal_count': len(LITERALS),
        'windows': groups,
        'own_store_sites_198d64': [f'0x{a:08x}' for a in stores_198d64],
        'decoded_store_sites_198eec': [f'0x{a:08x}' for a in stores_198eec],
        'false_decoded_store_198f64': 'skipped by unconditional branch 198f58 to 198f7c; literal pool, not reachable as instruction in this function',
        'validated_handle_interval': [1, 500],
        'table_store_interval_0x14': [f'0x{table_start:08x}', f'0x{table_last:08x}'],
        'current_task_pointer_slot': '0xc15bc210',
        'dispatcher_pointer_flow': '4e0c/4e5c clear current pointer; 4e6c reads scheduled pointer c15bc200 and 4e8c installs it in current pointer c15bc210',
        'tcb_base_values_needed_to_alias_preference': tcb_alias_bases,
        'deduction': 'table-slot stores cannot target c1401178 for a validated handle; three 198eec stores through current TCB pointer remain address-dependent, with exact alias bases listed',
        'limits': [
            'Current task pointer value at runtime is unknown; dispatcher links it to scheduled pointer, but no measured TCB allocation range is assumed.',
            '198eec also invokes 5384, 4034, 3f54, 4e18, 5394; 198d64 invokes other kernel helpers, whose side effects are not included.',
            'The disassembly includes literal-pool bytes at 198f64 that must not be treated as a reachable store.',
            'No actual kernel operation, camera, NAND image or RAM was executed or observed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'table_store_interval': evidence['table_store_interval_0x14'],
                      'tcb_alias_bases': tcb_alias_bases}))


if __name__ == '__main__':
    main()
