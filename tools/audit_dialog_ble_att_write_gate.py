#!/usr/bin/env python3
"""Read-only, bounded evidence for the ATT write permission and connection gates."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x19b64c: ('ldr', 'r0, [r6, #0x1c]'),
    0x19b650: ('strb', 'r0, [r4, #0x11]'),
    0x1f26f4: ('ldrb', 'r0, [r4, #0x11]'),
    0x1f26fc: ('tst', 'r0, #2'),
    0x1f2700: ('movne', 'fp, #2'),
    0x1f2704: ('tst', 'r0, #8'),
    0x1f2708: ('orrne', 'fp, fp, #1'),
    0x1f2730: ('strh', 'fp, [sp, #0x14]'),
    0x1f2744: ('strb', 'r0, [sp, #0x2c]'),
    0x1f275c: ('bl', '#0x1d9e8c'),
    0x1d9f48: ('ldrh', 'r2, [r4, #0xc]'),
    0x1d9f50: ('strh', 'r2, [r5]'),
    0x1d9f40: ('strb', 'r0, [r5, #3]'),
    0x1dd610: ('cmp', 'r0, #0'),
    0x1dd650: ('add', 'r0, r0, r3, lsl #3'),
    0x1dd668: ('strne', 'r2, [r1]'),
    0x1dcfb4: ('ldrb', 'r2, [r1, #0x12]'),
    0x1dcfb8: ('tst', 'r2, #4'),
    0x1dcfc0: ('cmpne', 'r3, #2'),
    0x1dcfc8: ('tst', 'r2, #8'),
    0x1dcfd0: ('cmpne', 'r2, #1'),
    0x1dd000: ('bl', '#0x1dd684'),
    0x1dd690: ('ldr', 'r7, [sp, #0x3c]'),
    0x1dd694: ('ldr', 'sl, [sp, #0x44]'),
    0x1dd6a4: ('cmp', 'r4, #0xd2'),
    0x1dd6b0: ('cmp', 'r4, #0x12'),
    0x1dd6c8: ('mov', 'r1, r7'),
    0x1dd6d0: ('bl', '#0x1dcc9c'),
    0x1dd6d8: ('beq', '#0x1dd740'),
    0x1dccb4: ('movs', 'r7, r1'),
    0x1dccd4: ('ldrh', 'r0, [r7]'),
    0x1dccd8: ('tst', 'r0, #1'),
    0x1dcce0: ('strbeq', 'r0, [sl]'),
    0x1dccec: ('ldrb', 'r0, [r5, #0xc]'),
    0x1dcd1c: ('bl', '#0x1e883c'),
    0x1dcd28: ('bls', '#0x1dce54'),
    0x1e8218: ('ldr', 'r0, [pc, #0x5c]'),
    0x1e821c: ('ldr', 'r4, [r0, #0x76c]'),
    0x1e886c: ('bl', '#0x1e8794'),
    0x1e8870: ('subs', 'r0, r0, #1'),
    0x1e8984: ('ldrb', 'r0, [r4, #0xee]'),
    0x1e898c: ('moveq', 'r0, #1'),
    0x1e8998: ('moveq', 'r0, #2'),
    0x1dcd38: ('ldrh', 'r0, [r7]'),
    0x1dcd3c: ('tst', 'r0, #4'),
    0x1dcd40: ('beq', '#0x1dce00'),
    0x1dce00: ('ldrh', 'r0, [r7]'),
    0x1dce04: ('tst', 'r0, #0x40'),
    0x1dce08: ('beq', '#0x1dce28'),
    0x1dce30: ('strb', 'r1, [sl]'),
    0x1dce34: ('mov', 'r0, #1'),
    0x1f2768: ('tst', 'r0, #0x30'),
    0x1f276c: ('beq', '#0x1f2878'),
    0x1f27a8: ('add', 'r0, r0, #0x2900'),
    0x1f2858: ('strh', 'r0, [sp, #0x14]'),
    0x1f2860: ('strb', 'r0, [sp, #0x2c]'),
    0x1f2868: ('bl', '#0x1d9e8c'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    assert int(im.disasm(0x1e8218, 0x1e821c)[0]['literal']['u32'], 16) == 0xc145021c
    saved = {}
    for name, address, prop in (('a0', 0xc09c3828, 8), ('a7', 0xc09c38d0, 0x10)):
        assert im.u32(address+0x14) == prop
        saved[name] = {'row': im.span(address, 0x1c), 'property': prop,
                       'value_permission_from_property': (2 if prop & 2 else 0) | (1 if prop & 8 else 0)}
    windows = {}
    for name, start, end in (
        ('property_transfer', 0x19b638, 0x19b660),
        ('value_builder', 0x1f26f4, 0x1f276c),
        ('cccd_builder', 0x1f2770, 0x1f27ac),
        ('cccd_registration', 0x1f2850, 0x1f2874),
        ('attribute_storage', 0x1d9f40, 0x1d9f88),
        ('handle_lookup', 0x1dd624, 0x1dd680),
        ('service_gate_and_call', 0x1dcfa8, 0x1dd004),
        ('argument_bridge', 0x1dd684, 0x1dd6dc),
        ('attribute_precheck', 0x1dcc9c, 0x1dcd44),
        ('special_security_result', 0x1e883c, 0x1e8894),
        ('special_state_result', 0x1e8984, 0x1e89a8),
        ('permission_middle', 0x1dcd64, 0x1dcde0),
        ('permission_simple_exit', 0x1dce00, 0x1dce3c),
        ('callback_delivery', 0x1dd774, 0x1dd7b0),
        ('callback_indirect', 0x1dd81c, 0x1dd854),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Conditional ATT value/CCCD permission construction and ingress precheck; no radio or camera execution',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'saved_characteristics': saved,
        'windows': windows,
        'derived_if_registration_succeeds': {
            'a0_value_permission': 1,
            'a7_value_permission': 0,
            'a7_cccd_permission': 3,
            'permission_bit_1': 'checked by 0x1dccd8 before value-write dispatch',
            'separate_service_flags': 'bits 4 and 8 of service+0x12 checked against connection+0xc before 0x1dd684',
        },
        'limits': [
            'Saved property is conditionally transferred to a runtime record; actual registration/handle and connection state are unmeasured.',
            'Bit 1 on the attribute is necessary for the shown write path, not sufficient for access before bonding.',
            'Service flags, connection state, global check 0x1e8210, and result of 0x1e883c are not resolved on a live camera.',
            'A7 CCCD is a distinct attribute from the A7 characteristic value; selector 9 is not the selector-8 0x1005 route.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows),
                      'saved_properties': {k:v['property'] for k,v in saved.items()}}, ensure_ascii=False))


if __name__ == '__main__':
    main()
