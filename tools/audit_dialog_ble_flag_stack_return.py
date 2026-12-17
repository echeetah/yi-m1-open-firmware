#!/usr/bin/env python3
"""Read-only A32 evidence for the conditional BLE flag -> GUI stack-return chain."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


EXPECTED = {
    0x150284: ('ldr', 'r4, [pc, #0x6c]'),
    0x1502b0: ('subs', 'r6, r6, #0'),
    0x1502b4: ('beq', '#0x150300'),
    0x150300: ('bl', '#0x163a64'),
    0x150308: ('bne', '#0x15023c'),
    0x150320: ('cmp', 'r0, #0'),
    0x150324: ('bne', '#0x1503cc'),
    0x150368: ('cmp', 'r7, #1'),
    0x15036c: ('beq', '#0x15037c'),
    0x150370: ('bl', '#0x14b858'),
    0x150378: ('beq', '#0x150398'),
    0x150398: ('mov', 'r0, #1'),
    0x15039c: ('bl', '#0x1862fc'),
    0x1503c0: ('mov', 'r0, #1'),
    0x1503c4: ('str', 'r0, [r4, #0x3c]'),
    0x186300: ('mov', 'r6, r0'),
    0x186304: ('bl', '#0x1497ec'),
    0x186308: ('mov', 'r5, r0'),
    0x18630c: ('bl', '#0x1492ec'),
    0x186318: ('cmp', 'r0, #0x1d00'),
    0x186320: ('popeq', '{r4, r5, r6, pc}'),
    0x186328: ('mov', 'r0, r5'),
    0x18632c: ('bl', '#0x149c98'),
    0x186330: ('cmp', 'r0, #0'),
    0x186334: ('bne', '#0x186350'),
    0x186338: ('ldr', 'r0, [pc, #-0xc4]'),
    0x18633c: ('str', 'r6, [r0]'),
    0x186340: ('mov', 'r0, r5'),
    0x186344: ('mov', 'r1, #0x1d00'),
    0x186348: ('bl', '#0x1492fc'),
    0x149c98: ('ldr', 'r1, [r0, #0x180]'),
    0x149c9c: ('add', 'r1, r1, #1'),
    0x149ca0: ('cmp', 'r1, #0x40'),
    0x149ca4: ('ldrlt', 'r3, [r0, #0x184]'),
    0x149ca8: ('addlt', 'r2, r0, r1, lsl #2'),
    0x149cac: ('strlt', 'r3, [r2, #0x80]'),
    0x149cb0: ('strlt', 'r1, [r0, #0x180]'),
    0x149cb4: ('movlt', 'r0, #0'),
    0x149414: ('ldr', 'r1, [r0, #0x42c]'),
    0x149400: ('ldr', 'r1, [r3, #0x184]'),
    0x149404: ('ldr', 'r1, [r1]'),
    0x149408: ('ldr', 'r2, [pc, #0x9b0]'),
    0x14940c: ('cmp', 'r1, r2'),
    0x149410: ('bne', '#0x149420'),
    0x149424: ('ldr', 'r0, [r7]'),
    0x149428: ('str', 'r7, [r6, #0x184]'),
    0x186118: ('push', '{r4, r5, r6, lr}'),
    0x18611c: ('ldr', 'ip, [pc, #0x14c]'),
    0x186124: ('ldr', 'r2, [ip, #4]'),
    0x186128: ('cmp', 'r2, #1'),
    0x18612c: ('cmpne', 'r2, #3'),
    0x186130: ('bne', '#0x186188'),
    0x186134: ('bl', '#0x16993c'),
    0x16993c: ('ldr', 'r2, [r1, #8]'),
    0x169940: ('subs', 'r2, r2, #0x3a'),
    0x186138: ('beq', '#0x18614c'),
    0x18614c: ('bl', '#0x188af8'),
    0x188af8: ('mov', 'ip, lr'),
    0x188afc: ('ldr', 'r0, [r1, #0xc]'),
    0x188b00: ('bl', '#0x188ae0'),
    0x188ae0: ('ldr', 'r0, [r0, #4]'),
    0x188ae4: ('ldr', 'r0, [r0]'),
    0x186150: ('cmp', 'r0, #0x6f'),
    0x186154: ('bne', '#0x1862f4'),
    0x186158: ('bl', '#0x1497ec'),
    0x18615c: ('mvn', 'r1, #0'),
    0x186160: ('bl', '#0x1863cc'),
    0x186168: ('bl', '#0x1497f4'),
    0x18616c: ('cmp', 'r0, #0'),
    0x186170: ('ldreq', 'r1, [sp]'),
    0x186174: ('moveq', 'r0, r4'),
    0x186178: ('bleq', '#0x14976c'),
    0x1497f4: ('push', '{r4, lr}'),
    0x1497fc: ('ldr', 'r3, [r2, #0x180]'),
    0x149800: ('cmp', 'r3, #0'),
    0x149808: ('addge', 'ip, r2, r3, lsl #2'),
    0x14980c: ('ldrge', 'r4, [ip, #0x80]'),
    0x149810: ('subge', 'r3, r3, #1'),
    0x149814: ('strge', 'r3, [r2, #0x180]'),
    0x149818: ('ldrge', 'r2, [r4]'),
    0x14981c: ('strge', 'r0, [ip, #0x80]'),
    0x149820: ('strge', 'r2, [r1]'),
    0x1497ac: ('cmp', 'r4, #0xa00'),
    0x149774: ('bl', '#0x14e770'),
    0x14e770: ('mov', 'r2, #8'),
    0x14e774: ('b', '#0x14e69c'),
    0x14e69c: ('ldr', 'r1, [pc, #0x654]'),
    0x14e6a0: ('ldr', 'r0, [r1, r2]'),
    0x149778: ('cmp', 'r0, #0'),
    0x14978c: ('bne', '#0x1497a8'),
    0x1497b0: ('bne', '#0x1497c0'),
    0x1497b8: ('bl', '#0x185f30'),
    0x185f38: ('bl', '#0x150f40'),
    0x150f40: ('ldr', 'r1, [pc, #0x2ac]'),
    0x150f44: ('ldrsb', 'r0, [r1, #0x7c]'),
    0x150f48: ('bx', 'lr'),
    0x185f3c: ('cmp', 'r0, #0'),
    0x185f40: ('beq', '#0x185f50'),
    0x185f50: ('ldr', 'r0, [pc, #0x344]'),
    0x185f54: ('bl', '#0x185edc'),
    0x185f08: ('bl', '#0x14f700'),
    0x185f0c: ('ldr', 'r0, [r0, #0x3c]'),
    0x185f10: ('bl', '#0xf6764'),
    0xf6764: ('cmp', 'r0, #1'),
    0xf6768: ('moveq', 'r0, #1'),
    0x185f14: ('bleq', '#0x14fe54'),
    0x14fe68: ('str', 'r0, [r6, #0x3c]'),
    0x14fe7c: ('bne', '#0x150060'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in EXPECTED.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    for pc, value in {0x150284: 0xc1433f70, 0x186338: 0xc15579d8,
                      0x18611c: 0xc15579d4, 0x185f50: 0xc09ccc58,
                      0x149408: 0x0a01, 0x150f40: 0xc1534d00,
                      0x14e69c: 0xc09c1c54}.items():
        assert im.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    descriptors = {}
    for index, expected_id in ((9, 0xa00), (25, 0x1d00), (36, 0xa01)):
        pointer = im.u32(0x61bb10 + index * 4)
        assert im.u32(pointer) == expected_id
        descriptors[f'0x{expected_id:04x}'] = {
            'index': index, 'pointer': f'0x{pointer:08x}',
            'id': im.span(pointer, 4),
            'event_callback_414': im.span(pointer + 0x414, 4),
            'lifecycle_callback_42c': im.span(pointer + 0x42c, 4),
        }
    assert descriptors['0x1d00']['lifecycle_callback_42c']['bytes_hex'] == 'dc5e1800'
    assert descriptors['0x0a01']['lifecycle_callback_42c']['bytes_hex'] == 'a4a01700'
    assert descriptors['0x0a00']['lifecycle_callback_42c']['bytes_hex'] == '58511800'
    stack_model = []
    for old_index in (-1, 0, 62):
        pushed_index = old_index + 1
        assert pushed_index < 0x40
        pushed_slot = 0xc09bbf58 + 0x80 + pushed_index * 4
        popped_slot = 0xc09bbf58 + 0x80 + pushed_index * 4
        assert pushed_slot == popped_slot
        stack_model.append({'old_index': old_index, 'pushed_index': pushed_index,
                            'slot': f'0x{pushed_slot:08x}',
                            'result_if_saved_descriptor_is_0a00': '0x0a00'})
    result = {
        'scope': 'Conditional ...a0 fallback writer -> saved GUI screen -> event 0x3a/inner 0x6f -> 0x185edc -> confirm(1)',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'descriptors': descriptors, 'stack_model': stack_model,
        'conditional_path': [
            'Before 0x1862fc: current descriptor 0x0a00, A!=1, B=0, C=1, subtype5 ...a0, r6=0, selected fallback helpers return as specified.',
            '0x149c98 pushes current 0x0a00 descriptor, 0x18633c sets c15579d8=1, 0x1492fc may select 0x1d00.',
            'Only after 0x1862fc returns, 0x1503c4 writes c1433fac=1.',
            'Later event: current descriptor 0x1d00, event[+8]=0x3a, *(*([event+0xc]+4))=0x6f, stack top still 0x0a00.',
            '0x1497f4 pops 0x0a00; surviving C=[c09c1c5c]!=0 makes 0x14976c enter 0x185f30; signed [c1534d7c]=0 makes 0x150f40 return zero; 0x185edc reads surviving c1433fac=1 and calls 0x14fe54(1).',
            '0x14fe54 clears c1433fac on entry; further guard c1433f94==1 or c1434448==1 still required.'
        ],
        'limitations': [
            'The event producer, physical button identity, runtime stack contents and exact helper returns are not established.',
            'The 0x149414 +0x42c callback belongs to the OLD descriptor only when switching TO 0x1d00 FROM 0x0a01; it does not imply invocation of the 0x1d00 descriptor callback at that point.',
            'Intermediate callees and asynchronous events may overwrite the flag or stack; the model is conditional, not an observed camera trace.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; three saved descriptors; three stack-index examples')


if __name__ == '__main__':
    main()
