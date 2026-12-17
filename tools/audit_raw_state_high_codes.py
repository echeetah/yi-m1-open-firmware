#!/usr/bin/env python3
"""Read-only bounded trace of state codes 10/11/14 in 0x2eed48."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2ef124, 'mov', 'r0, r7'),
    (0x2ef128, 'bl', '#0x2eed48'),
    (0x2eed54, 'mov', 'r7, #0'),
    (0x2eed58, 'mov', 'r6, r0'),
    (0x2eed5c, 'cmp', 'r6, #9'),
    (0x2eed60, 'bgt', '#0x2eee94'),
    (0x2eee94, 'mov', 'r0, #0'),
    (0x2eee98, 'bl', '#0x402330'),
    (0x2eee9c, 'strh', 'r7, [sp, #0x1c]'),
    (0x2eeea0, 'add', 'r0, sp, #0x1c'),
    (0x2eeea4, 'bl', '#0x40457c'),
    (0x2eeea8, 'cmp', 'r6, #8'),
    (0x2eeeac, 'bgt', '#0x2eef30'),
    (0x2eef30, 'cmp', 'r6, #9'),
    (0x2eef34, 'bgt', '#0x2ef08c'),
    (0x2ef08c, 'mov', 'r0, #0'),
    (0x2ef090, 'bl', '#0x402354'),
    (0x2ef094, 'cmp', 'r6, #8'),
    (0x2ef0a0, 'cmp', 'r6, #0x1b'),
    (0x2ef0a8, 'movle', 'r1, #2'),
    (0x2ef0ac, 'strh', 'r7, [sp, #0x30]'),
    (0x2ef0b0, 'add', 'r0, sp, #0x30'),
    (0x2ef0b4, 'bl', '#0x401284'),
    (0x2ef0b8, 'mov', 'r0, #0'),
    (0x2ef0c0, 'pop', '{r4, r5, r6, r7, sl, pc}'),
    (0x40457c, 'b', '#0x402528'),
    (0x402528, 'ldrh', 'r2, [r0]'),
    (0x402534, 'cmp', 'r2, #0'),
    (0x40253c, 'ldr', 'r1, [pc, #0x414]', 0xc15b0adc),
    (0x402594, 'str', 'r3, [r1]'),
    (0x4025a0, 'bx', 'lr'),
    (0x401288, 'mov', 'r7, r0'),
    (0x40128c, 'ldrh', 'fp, [r7]'),
    (0x401290, 'mov', 'sl, r1'),
    (0x401294, 'cmp', 'fp, #0'),
    (0x4012a4, 'ldr', 'r0, [pc, #0x29c]', 0x30002048),
    (0x4012d0, 'ldr', 'r6, [pc, #0x274]', 0x30152000),
    (0x4012ec, 'add', 'r0, r6, #0x500'),
    (0x4012f0, 'mov', 'r1, #0x80'),
    (0x4012f4, 'bl', '#0x18df70'),
    (0x4012f8, 'cmp', 'fp, #0'),
    (0x4012fc, 'beq', '#0x401398'),
    (0x401398, 'cmp', 'sl, #2'),
    (0x40139c, 'moveq', 'r0, #0'),
    (0x4013a4, 'str', 'r0, [r6]'),
    (0x4013ac, 'str', 'r0, [r6, #8]'),
    (0x4013b0, 'str', 'r0, [r6, #4]'),
    (0x4013b8, 'pop', '{r4, r5, r6, r7, sl, fp, pc}'),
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
    # Fixed caller arguments and branch comparisons for all three high codes.
    for code in (10, 11, 14):
        assert code > 9 and code > 8 and code <= 0x1b
    leaf_setters = [im.disasm(0x402330, 0x402348), im.disasm(0x402354, 0x40236c)]
    assert all(not any(r['mnemonic'] in ('bl', 'blx') for r in body) for body in leaf_setters)
    type_zero = im.disasm(0x402528, 0x4025a4)
    assert not any(r['mnemonic'] in ('bl', 'blx') for r in type_zero)
    zero_words = im.disasm(0x18df70, 0x18e000)
    assert not any(r['mnemonic'] in ('bl', 'blx') for r in zero_words)
    result = dict(
        scope='Restricted synchronous 0x2eed48 path for input 10/11/14, saved A32 only.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        high_code_route=im.disasm(0x2eee94, 0x2eeeb0) + im.disasm(0x2eef30, 0x2eef38)
                        + im.disasm(0x2ef08c, 0x2ef0c4),
        leaf_setters=leaf_setters,
        type_zero_descriptor_copier=type_zero,
        mmio_output=im.disasm(0x401284, 0x401300) + im.disasm(0x401398, 0x4013bc),
        zero_words=zero_words,
        derived=dict(codes=[10, 11, 14], descriptor_type=0, output_selector=2,
                     touched_ram=['0xc15b0adc', '0xc15b0ae0'],
                     direct_mmio_bases=['0x30002048', '0x30152000'],
                     clear_region_start='0x30152500', clear_region_word_count=128),
        limitations=[
            'This is only the direct call to 0x2eed48 after 0x2ef0f4 reaches it; earlier helpers remain outside scope.',
            'Runtime memory values, hardware behavior and asynchronous effects are not observed.',
            'The 0x401284 branch depends on descriptor type 0 and selector 2 as derived from the same path.',
            'No assertion about code 9, which takes a longer distinct path.',
            'No physical-button to GUI_event bridge is established.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('raw state high-code route verified')


if __name__ == '__main__':
    main()
