#!/usr/bin/env python3
"""Read-only bounded trace of state code 9 in 0x2eed48."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2eed54, 'mov', 'r7, #0'),
    (0x2eed58, 'mov', 'r6, r0'),
    (0x2eed5c, 'cmp', 'r6, #9'),
    (0x2eed60, 'bgt', '#0x2eee94'),
    (0x2eed64, 'mov', 'r0, #1'),
    (0x2eed68, 'bl', '#0x402330'),
    (0x2eed70, 'cmp', 'r6, #8'),
    (0x2eed74, 'bgt', '#0x2eee3c'),
    (0x2eee3c, 'add', 'r0, r4, #0x16c'),
    (0x2eee44, 'strh', 'r1, [sp, #0x1c]'),
    (0x2eee8c, 'strh', 'r0, [sp, #0x2e]'),
    (0x2eee90, 'b', '#0x2eeea0'),
    (0x2eeea4, 'bl', '#0x40457c'),
    (0x2eeea8, 'cmp', 'r6, #8'),
    (0x2eeeac, 'bgt', '#0x2eef30'),
    (0x2eef30, 'cmp', 'r6, #9'),
    (0x2eef34, 'bgt', '#0x2ef08c'),
    (0x2eef38, 'mov', 'r0, #1'),
    (0x2eef3c, 'bl', '#0x402354'),
    (0x2eef40, 'ldr', 'r4, [pc, #0x644]', 0xc14c5dc4),
    (0x2eef44, 'cmp', 'r6, #8'),
    (0x2eef48, 'addgt', 'r0, r4, #0x16c'),
    (0x2eef50, 'strhgt', 'r1, [sp, #0x30]'),
    (0x2eef54, 'movgt', 'r1, #0'),
    (0x2eef58, 'bgt', '#0x2ef02c'),
    (0x2ef03c, 'bl', '#0x327824'),
    (0x2ef058, 'bl', '#0x327824'),
    (0x2ef084, 'bl', '#0x404580'),
    (0x2ef088, 'b', '#0x2ef094'),
    (0x40457c, 'b', '#0x402528'),
    (0x404580, 'b', '#0x402660'),
    (0x327824, 'add', 'r1, r1, #1'),
    (0x327828, 'cmp', 'r1, #0x19'),
    (0x32782c, 'mov', 'pc, lr'),
    (0x2ef094, 'cmp', 'r6, #8'),
    (0x2ef0a0, 'cmp', 'r6, #0x1b'),
    (0x2ef0a8, 'movle', 'r1, #2'),
    (0x2ef0ac, 'strh', 'r7, [sp, #0x30]'),
    (0x2ef0b4, 'bl', '#0x401284'),
    (0x2ef0c0, 'pop', '{r4, r5, r6, r7, sl, pc}'),
    (0x40128c, 'ldrh', 'fp, [r7]'),
    (0x4012f8, 'cmp', 'fp, #0'),
    (0x4012fc, 'beq', '#0x401398'),
    (0x401398, 'cmp', 'sl, #2'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for item in ANCHORS:
        address, mnemonic, operands = item[:3]
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if len(item) == 4:
            assert int(row['literal']['u32'], 16) == item[3], row
        anchors.append(row)
    leafs = [(0x402330, 0x402348), (0x402354, 0x40236c),
             (0x402528, 0x402660), (0x402660, 0x402700), (0x327824, 0x327830)]
    leaf_bodies = []
    for start, end in leafs:
        rows = im.disasm(start, end)
        assert not any(r['mnemonic'] in ('bl', 'blx') for r in rows)
        leaf_bodies.append(dict(start=f'0x{start:08x}', end_exclusive=f'0x{end:08x}', rows=rows))
    result = dict(
        scope='Restricted synchronous 0x2eed48 path for input code 9; saved A32 only.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        code_nine_prefix=im.disasm(0x2eed48, 0x2eed78) + im.disasm(0x2eee3c, 0x2eeeb0),
        code_nine_copiers=im.disasm(0x2eef30, 0x2eef5c) + im.disasm(0x2ef02c, 0x2ef08c),
        tail=im.disasm(0x2ef094, 0x2ef0c4),
        leaf_bodies=leaf_bodies,
        output_function=im.disasm(0x401284, 0x401300) + im.disasm(0x401398, 0x4013bc),
        derived=dict(input_code=9, first_copier_input='runtime halfwords at c14c5dc4+0x16c',
                     final_descriptor_type=0, final_output_selector=2,
                     direct_mmio_bases=['0x30002048', '0x30152000']),
        limitations=[
            'The 0x402528 and 0x402660 copiers branch on RAM halfwords, but contain no nested BL/BLX in their saved bodies.',
            'The caller-supplied value 1 for RAM setters may be overwritten by subsequent copiers; final RAM values are not inferred.',
            'Only the direct 0x2eed48 segment is bounded, not earlier 0x2ef0f4 helpers or later case branches.',
            'MMIO/IRQ consequences and live camera state remain unknown.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('raw state code-nine route verified')


if __name__ == '__main__':
    main()
