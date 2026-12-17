#!/usr/bin/env python3
"""Read-only, bounded audit of the queue object's base versus GUI descriptor."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import Image, sha


BASE_SLOT = 0xc15998d8
GUI = 0xc09ccc58
SETTER = 0x2d91e4
GETTER = 0x2d91fc


def instruction(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()

    anchors = [
        (0x2d91e4, 'lsl', 'r0, r0, #2'),
        (0x2d91e8, 'ldr', 'r1, [pc, #0x52c]'),
        (0x2d91ec, 'sub', 'r0, r0, #0x40000000'),
        (0x2d91f0, 'str', 'r0, [r1]'),
        (0x2d9200, 'ldr', 'r3, [pc, #0x514]'),
        (0x2d9204, 'ldr', 'r2, [r3]'),
        (0x2d9208, 'cmp', 'r2, #0'),
        (0x2d920c, 'movne', 'r3, #0x4a0'),
        (0x2d9210, 'mulne', 'r0, r3, r0'),
        (0x2d9214, 'movne', 'r3, #0x2e40'),
        (0x2d9218, 'mlane', 'r0, r3, r1, r0'),
        (0x2d921c, 'addne', 'r0, r2, r0'),
        (0x2d9224, 'bne', '#0x2d925c'),
        (0x2d9228, 'ldr', 'r2, [pc, #0x4f0]'),
        (0x2d922c, 'mov', 'r1, sp'),
        (0x2d9230, 'ldr', 'r0, [r2]'),
        (0x2d9234, 'mov', 'r2, #0'),
        (0x2d9238, 'bl', '#0x1985c8'),
        (0x2d9254, 'lsr', 'r0, r0, #2'),
        (0x2d9258, 'bl', '#0x2d91e4'),
        (0xfe248, 'mov', 'r4, r0'),
        (0xfe278, 'bl', '#0xfa84'),
        (0xfe27c, 'blne', '#0x2d91e4'),
        (0xfa88, 'mov', 'r5, r0'),
        (0xfa8c, 'bl', '#0x14dea4'),
        (0x14dea4, 'ldr', 'r0, [r4]'),
        (0x14dea8, 'cmp', 'r0, #0'),
        (0x9c5a8, 'add', 'r0, sp, #0x1c'),
        (0x9c5ac, 'mov', 'r1, #0x67'),
        (0x9c5b0, 'bl', '#0x18df70'),
        (0x9ca68, 'add', 'r0, sp, #0x1c'),
        (0x9ca6c, 'bl', '#0xfe23c'),
        (0x2d57a0, 'mov', 'r0, r1'),
        (0x2d57a4, 'bl', '#0x2d91fc'),
        (0x2d57ac, 'ldr', 'r1, [pc, #0xdd4]'),
        (0x2d57b4, 'bl', '#0x18df70'),
        (0x2d57bc, 'strb', 'r0, [r4, #0x493]'),
    ]
    checked = [instruction(im, *x) for x in anchors]
    assert im.disasm(0x2d91e8, 0x2d91ec)[0]['literal']['u32'] == f'0x{BASE_SLOT:08x}'
    assert im.disasm(0x2d9200, 0x2d9204)[0]['literal']['u32'] == f'0x{BASE_SLOT:08x}'
    assert im.disasm(0x2d9228, 0x2d922c)[0]['literal']['u32'] == '0xc09d9a94'
    assert im.disasm(0x2d57ac, 0x2d57b0)[0]['literal']['u32'] == '0x00000125'
    assert im.u32(GUI) == 0x1d00
    assert im.u32(GUI + 0x414) == 0x186118
    assert im.u32(GUI + 0x450) == 2

    expected = {
        SETTER: (0xfe27c, 0x2d9258),
        GETTER: (0x2d57a4, 0x2d5814, 0x2d59ac, 0x2d5a20, 0x2d9a44),
        0xfe23c: (0x9ca6c,),
    }
    branches = im.branch_candidates(expected)
    for target, pcs in expected.items():
        actual = tuple(int(x['vma'], 16) for x in branches[f'0x{target:08x}'])
        assert actual == pcs, (hex(target), actual)

    target_bytes = struct.pack('<I', BASE_SLOT)
    occurrences = {}
    for name, blob in im.blobs.items():
        positions = []
        i = blob.find(target_bytes)
        while i >= 0:
            positions.append(hex({'text': 0x2000, 'rodata': 0x43f800,
                                  'data': 0xc09b0000}[name] + i))
            i = blob.find(target_bytes, i + 1)
        occurrences[name] = positions
    assert occurrences == {'text': ['0x2d971c'], 'rodata': [], 'data': []}

    # (input << 2) - 0x40000000 == desired base, modulo 2**32.
    # Only the low 30 bits of the input can be recovered from this store.
    alias_conditions = []
    for r1_index, base in ((0, GUI), (1, GUI - 0x2e40)):
        low30 = ((base + 0x40000000) & 0xffffffff) >> 2
        assert ((low30 << 2) - 0x40000000) & 0xffffffff == base
        alias_conditions.append(dict(r0=0, r1_index=r1_index,
                                     required_base=f'0x{base:08x}',
                                     setter_input_low30=f'0x{low30:08x}',
                                     other_inputs=[f'0x{low30 + k * 0x40000000:08x}'
                                                   for k in range(4)]))

    result = dict(
        scope='Trusted SHA-checked .text/.rodata/.data, direct aligned A32 branches and exact literal bytes; no runtime state or indirect alias completeness.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked, branches=branches,
        base_slot_literal_occurrences=occurrences,
        windows={
            'base_setter_getter': im.disasm(0x2d91e4, 0x2d9264),
            'conditional_setter_call': im.disasm(0xfe23c, 0xfe284),
            'condition_helpers': im.disasm(0xfa84, 0xfa94)
                                 + im.disasm(0x14dea4, 0x14deb0),
            'caller_stack_zero': im.disasm(0x9c5a4, 0x9c5bc),
            'caller_to_conditional_setter': im.disasm(0x9ca60, 0x9ca74),
            'object_initialization': im.disasm(0x2d579c, 0x2d57c0),
            'mode_one_object': im.disasm(0x2d580c, 0x2d5828),
        },
        gui_descriptor=[im.span(GUI, 4), im.span(GUI + 0x414, 4),
                        im.span(GUI + 0x450, 4), im.span(GUI + 0x45c, 4)],
        alias_conditions=alias_conditions,
        limitations=[
            'c15998d8 is outside the three trusted persisted sections; its live initial value and computed/indirect writers are unknown.',
            'The conditional caller receives a stack structure initially zeroed, but intervening callees may change its first word; no whole-program side-effect proof is claimed.',
            'The fallback pointer produced through 0x1985c8 is unknown; equality with the GUI descriptor is not excluded.',
            'The 0x494-byte clear makes simultaneous use as an intact saved GUI descriptor inconsistent, but later rebuilding or runtime pointer changes are not excluded.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('base setter/getter, two direct setter call sites, five getter call sites, two alias equations')


if __name__ == '__main__':
    main()
