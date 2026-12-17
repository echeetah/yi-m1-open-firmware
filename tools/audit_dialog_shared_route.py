#!/usr/bin/env python3
"""Read-only byte audit joining the GUI-event and 0x1d00 callback reports."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x14de2c: ('ldr', 'r0, [r5]'),
    0x14de30: ('str', 'r0, [sp, #0x28]'),
    0x14de34: ('ldr', 'r0, [pc, #0x64]'),
    0x14de3c: ('ldr', 'r2, [r0, #0x78]'),
    0x14de40: ('add', 'r1, sp, #0x20'),
    0x14de44: ('blx', 'r2'),
    0x316ac8: ('mov', 'r6, r0'),
    0x316acc: ('mov', 'r5, r1'),
    0x1499bc: ('push', '{r1, r4, r5, r6, r7, lr}'),
    0x1499c0: ('bl', '#0x316ac8'),
    0x1499c4: ('ldr', 'r0, [r5, #8]'),
    0x1499c8: ('ldr', 'r4, [r6, #0x184]'),
    0x1499d4: ('beq', '#0x149c30'),
    0x1499e0: ('bne', '#0x149c30'),
    0x1499e4: ('mov', 'r0, r5'),
    0x1499e8: ('bl', '#0x149554'),
    0x149a1c: ('poplt', '{r1, r4, r5, r6, r7, pc}'),
    0x149c20: ('ldr', 'r0, [r6, #0x184]'),
    0x149c24: ('ldr', 'r2, [r0, #0x414]'),
    0x149c28: ('mov', 'r1, r5'),
    0x149c2c: ('blx', 'r2'),
    0x149364: ('ldr', 'r2, [pc, #0xa3c]'),
    0x149368: ('ldr', 'r1, [r2, r0, lsl #2]'),
    0x149374: ('ldr', 'r2, [r1]'),
    0x149428: ('str', 'r7, [r6, #0x184]'),
    0x14de80: ('bl', '#0x149fd0'),
    0x149fd0: ('ldr', 'r1, [pc, #-0x228]'),
    0x149fd4: ('ldr', 'r0, [r1, #0x184]'),
    0x14de84: ('ldr', 'r0, [r0, #0x41c]'),
    0x14de88: ('blx', 'r0'),
    0x185be8: ('push', '{r4, r5, r6, r7, lr}'),
    0x185c3c: ('ldr', 'r6, [pc, #0x638]'),
    0x185ce0: ('mov', 'r0, #1'),
    0x185ce4: ('str', 'r0, [r6, #4]'),
    0x186338: ('ldr', 'r0, [pc, #-0xc4]'),
    0x18633c: ('str', 'r6, [r0]'),
    0x186344: ('mov', 'r1, #0x1d00'),
    0x186348: ('bl', '#0x1492fc'),
    0x186118: ('push', '{r4, r5, r6, lr}'),
    0x186124: ('ldr', 'r2, [ip, #4]'),
    0x186128: ('cmp', 'r2, #1'),
    0x18612c: ('cmpne', 'r2, #3'),
    0x186144: ('blne', '#0x186000'),
    0x18601c: ('ldr', 'r2, [r7, #8]'),
    0x1860c4: ('str', 'r2, [r5]'),
    0x185fe0: ('moveq', 'r0, #1'),
    0x185fe4: ('bleq', '#0x14fe54'),
}


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        rows.append(row)
    literals = {a: im.u32(a) for a in (0x14dea0, 0x149da8, 0x18627c)}
    # The first two literal addresses are checked below by their disassembled readers.
    assert int(im.disasm(0x14de34, 0x14de38)[0]['literal']['u32'], 16) == 0xc09bbf58
    assert int(im.disasm(0x149364, 0x149368)[0]['literal']['u32'], 16) == 0x61bb10
    assert im.u32(0xc09bbfd0) == 0x1499bc
    assert im.u32(0xc09ccc58) == 0x1d00
    assert im.u32(0xc09ccc58 + 0x414) == 0x186118
    assert im.u32(0xc09ccc58 + 0x41c) == 0x185be8
    assert im.u32(0xc09cd0a8) == 2
    result = {
        'scope': 'SHA-256-verified canonical sections; conditional same-function path, not runtime execution',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'source_event_field': im.span(0x14de30, 4),
        'gui_manager_initial_pointer': im.span(0xc09bbfd0, 4),
        'screen_descriptor_code': im.span(0xc09ccc58, 4),
        'screen_descriptor_callback': im.span(0xc09ccc58 + 0x414, 4),
        'screen_lifecycle_callback': im.span(0xc09ccc58 + 0x41c, 4),
        'screen_descriptor_gate_initializer': im.span(0xc09cd0a8, 4),
        'literal_values': {hex(a): hex(v) for a, v in literals.items()},
        'finding': '0x1499bc and 0x149c20-2c are one function and use the same GUI event pointer r5; the stack side path occurs earlier but can return before screen callback.',
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(rows)} instruction anchors and five data words')


if __name__ == '__main__':
    main()
