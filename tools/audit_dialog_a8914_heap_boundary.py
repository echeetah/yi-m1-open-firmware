#!/usr/bin/env python3
"""Bounded static proof of the normal RTOS pool and a8914 direct-call fan-in."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x2070: ('ldr', 'r0, [pc, #0xdc]'),
    0x2074: ('ldr', 'r1, [pc, #0xdc]'),
    0x2078: ('str', 'r0, [r1]'),
    0x207c: ('ldr', 'r0, [pc, #0xd8]'),
    0x2080: ('ldr', 'r1, [pc, #0xd8]'),
    0x2084: ('str', 'r0, [r1]'),
    0x2088: ('b', '#0x5304'),
    0x4598: ('ldr', 'r2, [pc, #0xa0]'),
    0x459c: ('ldr', 'r1, [r2]'),
    0x45a0: ('mvn', 'r0, #0'),
    0x45a4: ('cmn', 'r1, #1'),
    0x45a8: ('movlo', 'r0, r1'),
    0x45ac: ('ldr', 'r2, [pc, #0x90]'),
    0x45b0: ('ldr', 'r1, [r2]'),
    0x45b8: ('add', 'r1, r1, #7'),
    0x45bc: ('bic', 'r1, r1, #7'),
    0x45c0: ('str', 'r1, [r5]'),
    0x45c4: ('add', 'r4, r1, #0x14'),
    0x45c8: ('sub', 'r2, r0, r4'),
    0x45cc: ('sub', 'r2, r2, #0x10'),
    0x4478: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x4498: ('ldr', 'r0, [pc, #0x19c]'),
    0x449c: ('ldr', 'r6, [r0]'),
    0x44a8: ('bl', '#0x42bc'),
    0x450c: ('mov', 'r0, r4'),
    0x2ef4: ('tst', 'r1, #0x20'),
    0x2ef8: ('beq', '#0x2f10'),
    0x2f00: ('ldreq', 'r6, [r5, #0x1c]'),
    0x2f10: ('mov', 'r0, sl'),
    0x2f14: ('bl', '#0x4478'),
    0x2f84: ('add', 'r0, sl, r6'),
    0x2f88: ('str', 'r0, [r4, #0x6c]'),
    0xa7318: ('push', '{r4, r5, r6, r7, lr}'),
    0xa850c: ('bl', '#0xa7318'),
    0xa8350: ('push', '{r4, r5, r6, r7, sl, fp, lr}'),
    0xa895c: ('bl', '#0xa8350'),
    0xa8914: ('push', '{r4, r5, r6, lr}'),
    0x89540: ('bl', '#0xa8914'),
    0x934e4: ('bl', '#0xa8914'),
    0xa1900: ('bl', '#0xa8914'),
    0xc2b28: ('bl', '#0xa8914'),
    0x89484: ('push', '{r4, r5, lr}'),
    0x934d0: ('push', '{r4, lr}'),
    0xa186c: ('push', '{r4, r5, lr}'),
    0xc2868: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x898b4: ('bl', '#0x89484'),
    0x8a858: ('bl', '#0x89484'),
    0xf5960: ('bl', '#0x934d0'),
    0x8ac40: ('bl', '#0xa186c'),
    0x8b128: ('bl', '#0xc2868'),
}

EXPECTED_CALLERS = {
    0xa7318: [0xa850c],
    0xa8350: [0xa895c],
    0xa8914: [0x89540, 0x934e4, 0xa1900, 0xc2b28],
    0x89484: [0x898b4, 0x8a858],
    0x934d0: [0xf5960],
    0xa186c: [0x8ac40],
    0xc2868: [0x8b128],
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = image.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    literals = {
        0x2070: 0xc16d7ba0, 0x2074: 0xc15cb6dc,
        0x207c: 0xc18120a0, 0x2080: 0xc15cb6e0,
        0x4598: 0xc15cb6e0, 0x45ac: 0xc15cb6dc,
        0x4498: 0xc15ca5cc,
    }
    for address, expected in literals.items():
        row = image.disasm(address, address + 4)[0]
        assert int(row['literal']['u32'], 16) == expected, row
    callers = image.branch_candidates(EXPECTED_CALLERS)
    for target, expected in EXPECTED_CALLERS.items():
        rows = callers[f'0x{target:08x}']
        assert [int(row['vma'], 16) for row in rows] == expected, (hex(target), rows)
        assert all(image.disasm(int(row['vma'], 16), int(row['vma'], 16)+4)[0]['mnemonic'] == 'bl'
                   for row in rows)
    normal_lower, normal_upper = literals[0x2070], literals[0x207c]
    object_base = 0xdf368c00
    assert normal_lower < normal_upper < object_base
    result = {
        'scope': 'Startup pool initialization, normal task allocator selection, and two levels of exact A32 direct branch encodings for a7318. Does not prove which TCB runs a8914, all indirect callers, allocator integrity, or all explicit alternate stacks.',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literals': {f'0x{k:08x}': f'0x{v:08x}' for k, v in literals.items()},
        'normal_pool_bounds': [f'0x{normal_lower:08x}', f'0x{normal_upper:08x}'],
        'object_base': f'0x{object_base:08x}',
        'pool_upper_to_object_gap': object_base - normal_upper,
        'callers': callers,
        'windows': {
            'startup': image.disasm(0x2070, 0x208c),
            'pool_init': image.disasm(0x4594, 0x463c),
            'allocator': image.disasm(0x4478, 0x4514),
            'task_stack_selection': image.disasm(0x2ef4, 0x2f24),
            'call_89540': image.disasm(0x89530, 0x89548),
            'call_934e4': image.disasm(0x934d0, 0x934ec),
            'call_a1900': image.disasm(0xa18ec, 0xa1908),
            'call_c2b28': image.disasm(0xc2b18, 0xc2b30),
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; pool upper gap {object_base-normal_upper:#x}; '
          '4 direct a8914 call-sites, 5 second-level call-sites')


if __name__ == '__main__':
    main()
