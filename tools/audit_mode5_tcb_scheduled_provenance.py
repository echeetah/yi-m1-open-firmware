#!/usr/bin/env python3
"""Read-only selected scheduler routes feeding current TCB used by 198eec."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


WINDOWS = {
    'scheduler_init': (0x3894, 0x38b0),
    'ready_insert': (0x39b0, 0x3a14),
    'ready_change_tail': (0x3bb0, 0x3be4),
    'ready_select': (0x3c04, 0x3c68),
    'kernel_ready_insert_tail': (0x199cc0, 0x199cf4),
    'kernel_ready_remove_tail': (0x199ddc, 0x199e04),
    'dispatcher_current_slot': (0x4e4c, 0x4e60),
    'dispatcher_select': (0x4e60, 0x4e90),
    'sem_wait_tcb_write': (0x198f48, 0x198f50),
    'sem_wait_tcb_store': (0x199018, 0x19902c),
}

ANCHORS = {
    0x3898: ('ldr', 'r2, [pc, #0x438]'),
    0x389c: ('mov', 'r4, #0'),
    0x38a0: ('str', 'r4, [r2]'),
    0x38a8: ('ldr', 'r2, [pc, #0x42c]'),
    0x38ac: ('str', 'r0, [r2]'),
    0x39b4: ('mov', 'r4, r0'),
    0x39bc: ('ldr', 'r5, [pc, #0x31c]'),
    0x39c0: ('ldrb', 'r6, [r4, #0x22]'),
    0x39d4: ('stm', 'r4, {r0, r1}'),
    0x39e4: ('str', 'r4, [r0, #4]'),
    0x3a04: ('ldrlt', 'r0, [pc, #0x2cc]'),
    0x3a0c: ('strlt', 'r4, [r0]'),
    0x3bc0: ('ldr', 'r1, [r6, #0x10c]'),
    0x3bc8: ('ldreq', 'r0, [r7, r0, lsl #3]'),
    0x3bcc: ('movne', 'r0, r1'),
    0x3bd0: ('ldr', 'r2, [pc, #0x100]'),
    0x3bdc: ('strne', 'r0, [r2]'),
    0x3c04: ('ldr', 'r3, [pc, #0xd4]'),
    0x3c44: ('ldr', 'r1, [r3, #0x10c]'),
    0x3c50: ('ldreq', 'r1, [r2, r1, lsl #3]'),
    0x3c54: ('ldr', 'r0, [pc, #0x7c]'),
    0x3c60: ('strne', 'r1, [r0]'),
    0x199cd0: ('ldr', 'r1, [r4, #0x10c]'),
    0x199ce8: ('ldreq', 'r1, [r1, #4]'),
    0x199cec: ('ldr', 'r2, [pc, #0x158]'),
    0x199cf0: ('str', 'r1, [r2]'),
    0x199de8: ('ldr', 'r1, [r5, #0x10c]'),
    0x199df8: ('ldreq', 'r1, [r0, #4]'),
    0x199dfc: ('ldr', 'r0, [pc, #0x48]'),
    0x199e00: ('str', 'r1, [r0]'),
    0x4e4c: ('ldr', 'r4, [pc, #0x288]'),
    0x4e5c: ('str', 'r0, [r4]'),
    0x4e60: ('ldr', 'r5, [pc, #0x27c]'),
    0x4e6c: ('ldr', 'r8, [r5]'),
    0x4e8c: ('str', 'r8, [r4]'),
    0x198f48: ('ldr', 'r5, [pc, #0x18]'),
    0x199018: ('ldr', 'r0, [r5]'),
    0x19901c: ('str', 'r1, [r0, #0x28]'),
    0x199024: ('str', 'sp, [r0, #0x38]'),
    0x199028: ('str', 'r6, [r0, #0x3c]'),
}

LITERALS = {
    0x3898: '0xc15bc200',
    0x38a8: '0xc15bc210',
    0x39bc: '0xc15bc214',
    0x3a04: '0xc15bc200',
    0x3bd0: '0xc15bc200',
    0x3c04: '0xc15bc214',
    0x3c54: '0xc15bc200',
    0x199cec: '0xc15bc200',
    0x199dfc: '0xc15bc200',
    0x4e4c: '0xc15bc210',
    0x4e60: '0xc15bc200',
    0x198f48: '0xc15bc210',
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    windows = {name: im.disasm(*bounds) for name, bounds in WINDOWS.items()}
    rows = {int(r['vma'], 16): r for group in windows.values() for r in group}
    for addr, expected in ANCHORS.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == expected, (hex(addr), row, expected)
    for addr, expected in LITERALS.items():
        assert rows[addr]['literal']['u32'] == expected, (hex(addr), rows[addr])
    blob = im.blobs['text']
    text_base = 0x2000
    slots = {text_base + offset for offset in range(0, len(blob) - 3, 4)
             if struct.unpack_from('<I', blob, offset)[0] == 0xc15bc200}
    xrefs = []
    for offset in range(0, len(blob) - 3, 4):
        word = struct.unpack_from('<I', blob, offset)[0]
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        address = text_base + offset
        displacement = word & 0xfff
        literal_slot = address + 8 + (displacement if word & 0x00800000 else -displacement)
        if literal_slot in slots:
            xrefs.append({'vma': f'0x{address:08x}', 'literal_slot': f'0x{literal_slot:08x}',
                          'destination_register': (word >> 12) & 15,
                          'bytes_hex': blob[offset:offset + 4].hex()})
    assert len(slots) == 29 and len(xrefs) == 70
    evidence = {
        'scope': 'selected direct scheduler writers of scheduled_task and dispatcher transfer to current_task; not exhaustive writer census',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ANCHORS),
        'asserted_literal_count': len(LITERALS),
        'windows': windows,
        'aligned_exact_literal_slots_c15bc200': [f'0x{a:08x}' for a in sorted(slots)],
        'aligned_a32_pc_relative_xref_candidates_c15bc200': xrefs,
        'route': [
            '3898..38ac clears scheduled and current slots at initialization',
            '39b0..3a0c can install incoming TCB r4 into scheduled from ready insert',
            '3bb0..3bdc and 3c04..3c60 select override TCB or ready-list head',
            '199cec/199dfc are additional direct scheduled stores from ready-list state',
            '4e6c..4e8c copies scheduled pointer into current pointer',
            '198f48/199018/19901c..28 dereference current pointer for three TCB fields',
        ],
        'alias_required_current_values': {
            '+0x28': '0xc1401150', '+0x38': '0xc1401140', '+0x3c': '0xc140113c'},
        'deduction': 'the selected normal scheduler routes propagate TCB pointers through ready-list or override fields to current; they do not synthesize preference-adjacent pointer constants',
        'limits': [
            'This is not all writers of c15bc200/c15bc210; 70 aligned PC-relative reference candidates to c15bc200 exist in saved .text, some may be data, and computed aliases are possible.',
            'The origin/allocation range of incoming TCB pointers and ready-list integrity are not proved here.',
            'An invalid TCB pointer or concurrent corruption could still satisfy the exact alias values.',
            'No live scheduler state or camera execution was observed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ANCHORS),
                      'selected_scheduled_writers': 5}))


if __name__ == '__main__':
    main()
