#!/usr/bin/env python3
"""Check the narrow direct ...a0 path and its local reset against the stage guard."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

ANCHORS = {
    0x15019c: ('add', 'r0, sp, #0x90'),
    0x1501b8: ('bl', '#0x163d78'),
    0x1501c4: ('bl', '#0x1902f8'),
    0x1501c8: ('movs', 'r6, r0'),
    0x1501d0: ('beq', '#0x150244'),
    0x150244: ('cmp', 'r7, #1'),
    0x150248: ('beq', '#0x150260'),
    0x150260: ('cmp', 'r6, #3'),
    0x150264: ('beq', '#0x150284'),
    0x150268: ('bl', '#0x1508a0'),
    0x15026c: ('mov', 'r7, #1'),
    0x150270: ('stm', 'r5, {r3, r4, r7}'),
    0x150274: ('bl', '#0x150934'),
    0x150278: ('cmp', 'r6, #0'),
    0x15027c: ('bne', '#0x150818'),
    0x150280: ('b', '#0x15038c'),
    0x15038c: ('mov', 'r0, #1'),
    0x150390: ('bl', '#0x14fe54'),
    0x150874: ('ldr', 'r4, [r5, #4]'),
    0x150878: ('ldr', 'r5, [pc, #-0x58c]'),
    0x15087c: ('mov', 'r0, r5'),
    0x150880: ('mov', 'r1, #3'),
    0x1508a0: ('mov', 'r7, lr'),
    0x1508a4: ('bl', '#0x150874'),
    0x1508a8: ('bl', '#0x18df70'),
    0x1508ac: ('mov', 'r3, fp'),
    0x1508b0: ('mov', 'pc, r7'),
    0x18df70: ('subs', 'r1, r1, #0xc'),
    0x18df74: ('mov', 'r2, #0'),
    0x18df78: ('blo', '#0x18dfe8'),
    0x18dfe8: ('adds', 'r1, r1, #0xc'),
    0x18dff0: ('str', 'r2, [r0], #4'),
    0x18dff4: ('subs', 'r1, r1, #1'),
    0x18dff8: ('bne', '#0x18dff0'),
    0x150934: ('mov', 'r7, lr'),
    0x150938: ('mov', 'r0, r5'),
    0x15093c: ('bl', '#0x272f8'),
    0x272f8: ('str', 'lr, [sp, #-4]!'),
    0x27300: ('blne', '#0x2723c'),
    0x272a0: ('mov', 'r0, r6'),
    0x272a4: ('bl', '#0x28400'),
    0x272a8: ('beq', '#0x272e0'),
    0x272ac: ('ldr', 'r6, [r0, #8]'),
    0x272b0: ('mov', 'r1, #0xb'),
    0x272b4: ('bl', '#0x18df70'),
    0x28400: ('mov', 'r7, lr'),
    0x28404: ('bl', '#0x26ec8'),
    0x28408: ('cmp', 'r0, #0'),
    0x26ed0: ('mov', 'r2, #0'),
    0x26ed4: ('ldr', 'r3, [pc, #0x688]'),
    0x26ed8: ('mov', 'r0, #0x2c'),
    0x26edc: ('mla', 'r0, r2, r0, r3'),
    0x26ee0: ('ldr', 'r3, [r0, #0x10]'),
    0x26eec: ('ldr', 'r3, [r0, #0xc]'),
    0x26ef0: ('cmp', 'r3, r1'),
    0x26ef4: ('bxeq', 'lr'),
    0x26ef8: ('add', 'r2, r2, #1'),
    0x26efc: ('cmp', 'r2, #0x10'),
    0x26f00: ('blt', '#0x26ed4'),
    0x14fe60: ('ldr', 'r6, [pc, #-0x60]'),
    0x14fe6c: ('ldr', 'r0, [r6, #0x24]'),
    0x14fe70: ('cmp', 'r0, #1'),
    0x14fe74: ('ldrne', 'r0, [r6, #0x4d8]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        anchors.append(row)
    assert im.disasm(0x150878,0x15087c)[0]['literal']['u32'] == '0xc1433f54'
    assert im.disasm(0x14fe60,0x14fe64)[0]['literal']['u32'] == '0xc1433f70'
    assert im.disasm(0x26ed4,0x26ed8)[0]['literal']['u32'] == '0xc1413458'
    reset_begin = 0xc1433f54
    reset_end_exclusive = reset_begin + 3*4
    stage_guard = 0xc1433f70 + 0x24
    assert reset_end_exclusive <= stage_guard
    cache_begin = 0xc1413458
    cache_end_exclusive = cache_begin + 16*0x2c
    assert cache_end_exclusive < stage_guard
    result = {
        'scope': 'Narrow saved-code branch for subtype-5 index-0 UUID with r7=1; local reset and the direct cache-slot clear in 0x2723c do not cover stage guard. Other helper effects and asynchronous interleavings are outside scope.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'reset_range': [f'0x{reset_begin:08x}', f'0x{reset_end_exclusive:08x}'],
        'stage_guard': f'0x{stage_guard:08x}',
        'cache_clear_range': [f'0x{cache_begin:08x}', f'0x{cache_end_exclusive:08x}'],
        'anchors': anchors,
        'windows': {
            'subtype5_a0_choice': im.disasm(0x15019c,0x1501d4) + im.disasm(0x150244,0x150284) + im.disasm(0x15038c,0x150398),
            'local_reset': im.disasm(0x150874,0x150884) + im.disasm(0x1508a0,0x1508b4) + im.disasm(0x18df70,0x18df8c) + im.disasm(0x18dfe8,0x18e000),
            'helper_call_and_cache_clear': im.disasm(0x150934,0x150944) + im.disasm(0x272f8,0x27308) + im.disasm(0x27284,0x272c0) + im.disasm(0x28400,0x28410) + im.disasm(0x26ec8,0x26f08),
            'callee_guard': im.disasm(0x14fe54,0x14fe80),
        },
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(anchors)} anchors; local reset [{reset_begin:#x},{reset_end_exclusive:#x}) excludes guard {stage_guard:#x}')


if __name__=='__main__':
    main()
