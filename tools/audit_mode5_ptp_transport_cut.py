#!/usr/bin/env python3
"""Bounded, byte-anchored mode-5 vs mode-8/PTP registration cut."""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES


def row(im, pc):
    return im.disasm(pc, pc + 4)[0]


def check(im, pc, mnemonic, operands, literal=None):
    item = row(im, pc)
    assert (item['mnemonic'], item['operands']) == (mnemonic, operands), item
    if literal is not None:
        assert item['literal']['u32'] == f'0x{literal:08x}', item
    return item


def word_slots(im, target):
    out = []
    for name, blob in im.blobs.items():
        base = BASES[name]
        for off in range(0, len(blob) - 3, 4):
            if struct.unpack_from('<I', blob, off)[0] == target:
                out.append(im.span(base + off, 4))
    return out


def main():
    im = Image()
    anchors = [
        check(im, 0x2fdfd0, 'mov', 'r0, #5'),
        check(im, 0x2fdfd4, 'bl', '#0x2ff564'),
        check(im, 0x2ff570, 'str', 'r0, [r1]'),
        check(im, 0x2ff604, 'bl', '#0x305778'),
        check(im, 0x2ff640, 'ldr', 'r0, [r6]'),
        check(im, 0x2ff644, 'cmp', 'r0, #5'),
        check(im, 0x2ff64c, 'bl', '#0x307670'),
        check(im, 0x2ff658, 'bleq', '#0x309c08'),
        check(im, 0x309c60, 'ldr', 'r2, [pc, #0x28]', 0x01010603),
        check(im, 0x2fdfe8, 'b', '#0x2fe028'),
        check(im, 0x2fdff8, 'ldr', 'r0, [pc, #0x47c]', 0x00000101),
        check(im, 0x2fe028, 'bl', '#0x309cf8'),
        check(im, 0x2fe5a0, 'bl', '#0x2fdf70'),
        check(im, 0x2fe5a4, 'mov', 'r4, r0'),
        check(im, 0x2fe600, 'cmp', 'r4, #8'),
        check(im, 0x2fe604, 'bleq', '#0x309d5c'),
        check(im, 0x2fe674, 'cmp', 'r4, #8'),
        check(im, 0x2fe678, 'bleq', '#0x309d5c'),
        check(im, 0x19ab64, 'ldr', 'r2, [pc, #0x318]', 0x19aa38),
        check(im, 0x19ab70, 'bl', '#0x19bed4'),
        check(im, 0x27b38, 'bl', '#0x19ab58'),
        check(im, 0x280b4, 'bl', '#0x27adc'),
        check(im, 0x26e84, 'ldrne', 'r0, [pc, #0x6c4]', 0x280ac),
        check(im, 0x163bf8, 'bleq', '#0x26e7c'),
        check(im, 0x163c48, 'ldr', 'r3, [pc, #0x274]', 0xc09c3828),
    ]
    target = 0x19ab58
    callers = im.branch_candidates([target])[f'0x{target:08x}']
    assert [x['vma'] for x in callers] == [
        '0x00027b38', '0x00107164', '0x001087d0']
    ptr_slots = word_slots(im, 0x19aa38)
    assert [x['vma'] for x in ptr_slots] == ['0x0019ae84']
    class_slots = word_slots(im, 0x3047fc)
    assert [x['vma'] for x in class_slots] == ['0x002fe488']
    obj = {
        'scope': 'direct A32 calls and aligned exact pointers in trusted sections; bounded mode dispatch and one BLE setup witness, no whole-program reachability claim',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'anchors': anchors,
        'mode5_branch': im.disasm(0x2fdfa0, 0x2fdff0),
        'mode5_init': im.disasm(0x2ff63c, 0x2ff65c),
        'mode8_event': im.disasm(0x2fe5f8, 0x2fe60c) + im.disasm(0x2fe670, 0x2fe680),
        'ptp_registrar_direct_callers': callers,
        'ptp_dispatch_pointer_slots': ptr_slots,
        'mode5_class_callback_pointer_slots': class_slots,
        'ble_setup_witness': im.disasm(0x163c38, 0x163c5c) + im.disasm(0x26e7c, 0x26e90),
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-ptp-transport-cut-177.json'
    out.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(anchors),
                      'registrar_direct_callers': len(callers),
                      'ptp_dispatch_pointer_slots': len(ptr_slots)}))


if __name__ == '__main__':
    main()
