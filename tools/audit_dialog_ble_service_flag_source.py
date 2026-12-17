#!/usr/bin/env python3
"""Bounded, read-only provenance of the BLE service write gate bit 4."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x27a3c: ('ldr', 'r5, [pc, #0x714]'),
    0x27a70: ('bl', '#0x19b52c'),
    0x27ab0: ('ldr', 'r0, [r5]'),
    0x27ab8: ('bl', '#0x19b5b0'),
    0x19b54c: ('add', 'r4, r0, #0x8000'),
    0x19b57c: ('bl', '#0x19cab8'),
    0x19b5a8: ('str', 'r4, [r5]'),
    0x19cb40: ('bl', '#0x1f24e8'),
    0x19cbbc: ('bl', '#0x1f25bc'),
    0x1f2520: ('bl', '#0x1f1944'),
    0x1f2568: ('mov', 'r0, #1'),
    0x1f2570: ('strb', 'r0, [r4, #0x38]'),
    0x1f2574: ('add', 'r0, r4, #0x1c'),
    0x1f2578: ('bl', '#0x1d9778'),
    0x1f2594: ('ldr', 'r1, [sp]'),
    0x1f259c: ('str', 'r1, [r4, #0xc]'),
    0x1d97cc: ('ldrb', 'r0, [r4, #0x1c]'),
    0x1d97d0: ('stm', 'sp, {r0, r5}'),
    0x1d97e4: ('bl', '#0x1de46c'),
    0x1de46c: ('push', '{r1, r2, r4, r5, r6, r7, sl, fp, lr}'),
    0x1de478: ('ldr', 'r5, [sp, #0x28]'),
    0x1de480: ('ldr', 'r6, [pc, #0x380]'),
    0x1de48c: ('str', 'r1, [r5]'),
    0x1de548: ('ldr', 'r1, [r5]'),
    0x1de550: ('bl', '#0x1f0a30'),
    0x1de570: ('ldr', 'r3, [r5]'),
    0x1f0a48: ('stm', 'r1, {r2, r3}'),
    0x1f0a50: ('str', 'r1, [r2, #4]'),
    0x1f0a54: ('str', 'r1, [r0]'),
    0x1de58c: ('ldrb', 'r1, [sp, #0x24]'),
    0x1de590: ('mov', 'r0, #4'),
    0x1de594: ('cmp', 'r1, #1'),
    0x1de598: ('movne', 'r0, #8'),
    0x1de59c: ('cmpne', 'r1, #2'),
    0x1de5a0: ('strbeq', 'r0, [r3, #0x12]'),
    0x1f2634: ('bl', '#0x1f1a50'),
    0x1f287c: ('mov', 'r1, #1'),
    0x1f2880: ('bl', '#0x1f1a50'),
    0x1f1a7c: ('ldr', 'r5, [r0, #0xc]'),
    0x1f1aa8: ('bl', '#0x1d97f8'),
    0x1d9858: ('ldrbeq', 'r0, [r5, #0x12]'),
    0x1d985c: ('orreq', 'r0, r0, #2'),
    0x1d9860: ('strbeq', 'r0, [r5, #0x12]'),
    0x1f25ec: ('bl', '#0x1f1944'),
    0x1f2644: ('ldr', 'r8, [r5, #0xc]'),
    0x1f275c: ('bl', '#0x1d9e8c'),
    0x1dd614: ('ldrne', 'r3, [pc, #0x1f4]'),
    0x1dd624: ('ldrb', 'ip, [r2, #0x12]'),
    0x1dd628: ('tst', 'ip, #2'),
    0x1dd64c: ('ldr', 'r0, [r2, #0xc]'),
    0x1dd668: ('strne', 'r2, [r1]'),
    0x1dcfb4: ('ldrb', 'r2, [r1, #0x12]'),
    0x1dcfb8: ('tst', 'r2, #4'),
    0x1dcfc0: ('cmpne', 'r3, #2'),
    0x1dcfd8: ('strbne', 'r0, [sl]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    assert int(im.disasm(0x27a3c, 0x27a40)[0]['literal']['u32'], 16) == 0xc150b25c
    assert int(im.disasm(0x1dd614, 0x1dd618)[0]['literal']['u32'], 16) == 0xc14545d4
    assert int(im.disasm(0x1de480, 0x1de484)[0]['literal']['u32'], 16) == 0xc14545d4
    assert 0x1c + 0x1c == 0x38
    assert 9 * 4 == 0x24
    calls = im.branch_candidates([0x1de46c, 0x1d9778, 0x1f24e8, 0x1f25bc])
    assert [r['vma'] for r in calls['0x001d9778']] == ['0x001f2578', '0x001f88e4']
    assert [r['vma'] for r in calls['0x001f24e8']] == ['0x0019cb40']
    assert [r['vma'] for r in calls['0x001f25bc']] == ['0x0019cbbc']
    windows = {}
    for name, start, end in (
        ('staging_to_service_and_value', 0x27a3c, 0x27ac0),
        ('service_id_production', 0x19b52c, 0x19b5b0),
        ('service_dispatch', 0x19cb20, 0x19cb48),
        ('service_descriptor', 0x1f24e8, 0x1f25b8),
        ('descriptor_wrapper', 0x1d9778, 0x1d97f8),
        ('service_allocator_entry', 0x1de46c, 0x1de4b8),
        ('service_list_link', 0x1de530, 0x1de574),
        ('list_insert_helper', 0x1f0a30, 0x1f0a58),
        ('service_flag_initialization', 0x1de570, 0x1de5a4),
        ('activation', 0x1f1a50, 0x1f1ae8),
        ('activation_flag', 0x1d983c, 0x1d9874),
        ('value_registration_service', 0x1f25bc, 0x1f2648),
        ('value_reactivation', 0x1f2878, 0x1f2890),
        ('incoming_handle_lookup', 0x1dd610, 0x1dd67c),
        ('incoming_service_gate', 0x1dcf98, 0x1dcfe0),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Conditional source of service+0x12 bit 4 and its match with incoming ATT service node',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'direct_callers': calls,
        'windows': windows,
        'derived_if_registration_succeeds': {
            'descriptor_byte_at_context_plus_0x38': 1,
            'service_flag_initial': 4,
            'service_flag_after_successful_activation_on_local_path': 6,
            'att_requirement_if_bit4_preserved': 'connection+0xc == 2',
        },
        'limits': [
            'The service object is matched by conditional pointer flow and runtime handle lookup, not live RAM observation.',
            'Other writers, aliasing, later mutation, and a second service instance are not excluded by this bounded trace.',
            'The meaning and first-pair value of connection+0xc are not established.',
            'Conditional ATT acceptance, 0x1005 delivery and no-touch pairing are not proved.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows), 'service_flag_initial': 4}, ensure_ascii=False))


if __name__ == '__main__':
    main()
