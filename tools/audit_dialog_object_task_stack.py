#!/usr/bin/env python3
"""Read-only A32 evidence for the raw-event object's task stack boundary."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x2f5c40: ('ldr', 'r1, [pc, #0xa28]'),
    0x2f5c44: ('ldr', 'r0, [pc, #0xa40]'),
    0x2f5c4c: ('str', 'r0, [r1]'),
    0x2f5c50: ('mov', 'r1, #0xf1'),
    0x2f5c54: ('bl', '#0x18df70'),
    0x2f5c9c: ('ldr', 'r2, [pc, #0x9ec]'),
    0x2f5ca0: ('mov', 'r3, #0xf'),
    0x2f5ca4: ('mov', 'ip, #0x1000'),
    0x2f5ca8: ('mov', 'r1, #0x21'),
    0x2f5cb0: ('add', 'r5, sp, #0x1c'),
    0x2f5cb4: ('stm', 'r5, {r0, r1, r2, r3, ip}'),
    0x2f5cb8: ('ldr', 'r0, [pc, #0x9d4]'),
    0x2f5cbc: ('str', 'r0, [sp, #0x38]'),
    0x2f5cc0: ('mov', 'r0, r5'),
    0x2f5cc4: ('bl', '#0x2eac'),
    0x2ef4: ('tst', 'r1, #0x20'),
    0x2ef8: ('beq', '#0x2f10'),
    0x2f00: ('ldreq', 'r6, [r5, #0x1c]'),
    0x2f04: ('beq', '#0x2f24'),
    0x2f10: ('mov', 'r0, sl'),
    0x2f14: ('bl', '#0x4478'),
    0x2f84: ('add', 'r0, sl, r6'),
    0x2f88: ('str', 'r0, [r4, #0x6c]'),
    0x2f6a48: ('push', '{r0, r1, r4, r5, lr}'),
    0xa7318: ('push', '{r4, r5, r6, r7, lr}'),
    0xa850c: ('bl', '#0xa7318'),
    0xa8914: ('push', '{r4, r5, r6, lr}'),
    0xa895c: ('bl', '#0xa8350'),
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
        0x2f5c40: 0xc14616d4,
        0x2f5c44: 0xdf368c00,
        0x2f5c9c: 0x2f6a48,
        0x2f5cb8: 0xdf369c00,
    }
    for address, expected in literals.items():
        assert int(image.disasm(address, address + 4)[0]['literal']['u32'], 16) == expected
    assert image.branch_candidates([0xa8350])['0x000a8350'][0]['vma'] == '0x000a895c'
    calls = image.branch_candidates([0xa8914])['0x000a8914']
    assert [r['vma'] for r in calls] == [
        '0x00089540', '0x000934e4', '0x000a1900', '0x000c2b28']

    object_base = literals[0x2f5c44]
    object_cleared_end = object_base + 0xf1 * 4
    stack_base = literals[0x2f5cb8]
    stack_end = stack_base + 0x1000
    assert object_cleared_end < stack_base
    result = {
        'scope': 'Conditional initializer and explicit alternate stack of entry 0x2f6a48 only. Does not locate the stack of the 0xa7318 call chain or prove runtime non-aliasing of its source buffer.',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors,
        'literal_values': {f'0x{k:08x}': f'0x{v:08x}' for k, v in literals.items()},
        'object_clear_words': 0xf1,
        'object_cleared_range': [f'0x{object_base:08x}', f'0x{object_cleared_end:08x}'],
        'entry_2f6a48_stack_range': [f'0x{stack_base:08x}', f'0x{stack_end:08x}'],
        'gap_bytes': stack_base - object_cleared_end,
        'calls_to_a8914': calls,
        'windows': {
            'zero_words_primitive': image.disasm(0x18df70, 0x18e000),
            'task_packet': image.disasm(0x2f5c9c, 0x2f5cc8),
            'creator_stack_selection': image.disasm(0x2ef4, 0x2f24),
            'creator_stack_top': image.disasm(0x2f74, 0x2f8c),
            'other_call_chain': image.disasm(0xa8914, 0xa8968),
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; object clear [{object_base:#x},{object_cleared_end:#x}); '
          f'task stack [{stack_base:#x},{stack_end:#x}); gap {stack_base - object_cleared_end:#x}')


if __name__ == '__main__':
    main()
