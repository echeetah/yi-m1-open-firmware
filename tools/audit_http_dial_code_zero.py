#!/usr/bin/env python3
"""Bounded SHA-bound audit of the visible code-zero GUI path from RC dial."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x252e0: ('ldr', 'r0, [sp, #0x10]'),
    0x25304: ('str', 'r0, [sp, #8]'),
    0x25310: ('tst', 'r0, #0x10000'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x14e3b4: ('bl', '#0x192c58'),
    0x14e3bc: ('str', 'r0, [sp, #0x34]'),
    0x14e3c4: ('cmp', 'r0, #0x400000'),
    0x14e3c8: ('bne', '#0x14e420'),
    0x14e424: ('bl', '#0x14df54'),
    0x14df6c: ('ldr', 'r0, [r5]'),
    0x14df7c: ('bl', '#0x14e510'),
    0x14e514: ('strb', 'r1, [r2]'),
    0x14df80: ('subs', 'r1, r0, #0x10'),
    0x14dff8: ('subs', 'r1, r1, r0'),
    0x14dffc: ('blo', '#0x14e3a4'),
    0x14e040: ('subs', 'r1, r1, r0'),
    0x14e04c: ('bne', '#0x14e3a4'),
    0x14e42c: ('ldr', 'r1, [sp, #0x34]'),
    0x14e430: ('mov', 'r4, #0'),
    0x14e43c: ('bls', '#0x14e474'),
    0x14e448: ('bls', '#0x14e474'),
    0x14e454: ('bls', '#0x14e474'),
    0x14e460: ('bls', '#0x14e474'),
    0x14e470: ('bne', '#0x14e47c'),
    0x14e480: ('bne', '#0x14e4b4'),
    0x14e488: ('bl', '#0x15de3c'),
    0x14e490: ('bl', '#0x14f47c'),
    0x14e498: ('bl', '#0x150064'),
    0x14e4a0: ('bl', '#0x150aa0'),
    0x14e4a8: ('bl', '#0x161ff4'),
    0x14e4b0: ('bl', '#0x14dd5c'),
    0x15de48: ('subs', 'r0, r0, r1'),
    0x15de50: ('bl', '#0x370d28'),
    0x370d28: ('cmp', 'r0, #1'),
    0x370d2c: ('popne', '{r4, pc}'),
    0x14f490: ('subs', 'r5, r5, r0'),
    0x14f494: ('bhs', '#0x14f4bc'),
    0x14f49c: ('subs', 'r5, r5, r0'),
    0x14f4a8: ('bl', '#0x14f6b0'),
    0x14f4ac: ('bl', '#0x18e764'),
    0x14f4b4: ('add', 'r0, r0, r1'),
    0x14f4b8: ('mov', 'pc, r0'),
    0x14f6b0: ('add', 'r0, r0, #0x14'),
    0x14f6b4: ('mov', 'r1, #9'),
    0x18e774: ('add', 'r3, r1, ip'),
    0x18e778: ('lsr', 'r3, r3, #1'),
    0x18e77c: ('ldrb', 'r4, [r0, r3]'),
    0x18e780: ('cmp', 'r2, r4'),
    0x18e784: ('movhi', 'ip, r3'),
    0x18e7a4: ('cmp', 'r3, r1'),
    0x18e7ac: ('ldrh', 'r0, [r0, #-2]'),
    0x14f680: ('pop', '{r0, r4, r5, r6, pc}'),
    0x15008c: ('bne', '#0x150818'),
    0x150ab4: ('ldr', 'r1, [r4]'),
    0x150abc: ('subs', 'r1, r1, r0'),
    0x150ac4: ('bl', '#0x370504'),
    0x150ac8: ('bleq', '#0x14e7c4'),
    0x370504: ('cmp', 'r1, #1'),
    0x162028: ('bhi', '#0x162048'),
    0x162064: ('blo', '#0x162260'),
    0x162098: ('cmp', 'r1, r0'),
    0x1620a4: ('b', '#0x162260'),
    0x14de2c: ('ldr', 'r0, [r5]'),
    0x14de30: ('str', 'r0, [sp, #0x28]'),
    0x14de40: ('add', 'r1, sp, #0x20'),
    0x14de44: ('blx', 'r2'),
    0x18601c: ('ldr', 'r2, [r7, #8]'),
    0x186024: ('sub', 'r0, r2, r0'),
    0x186028: ('cmp', 'r0, #0xc'),
    0x18602c: ('bhs', '#0x18610c'),
    0x18610c: ('bl', '#0x5818'),
    0x5818: ('ldr', 'r0, [r5]'),
    0x5820: ('mov', 'pc, lr'),
}


def subtract_trace(start, amounts):
    value = start
    trace = []
    for amount in amounts:
        previous = value
        value = (value - amount) & 0xffffffff
        trace.append(dict(subtrahend=f'0x{amount:x}', result=f'0x{value:08x}',
                          borrow=previous < amount, zero=value == 0))
    return trace


def main():
    path = Path(sys.argv[1])
    if path.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, expected in ANCHORS.items():
        actual = im.disasm(address, address+4)[0]
        assert (actual['mnemonic'], actual['operands']) == expected, (hex(address), actual)
        anchors.append(actual)

    assert im.disasm(0x14f498,0x14f49c)[0]['literal']['u32'] == '0xfffefff6'
    assert im.disasm(0x14f4a0,0x14f4a4)[0]['literal']['u32'] == '0x006b7ee8'
    assert im.disasm(0x14f4b0,0x14f4b4)[0]['literal']['u32'] == '0x0014f4bc'
    assert im.disasm(0x186018,0x18601c)[0]['literal']['u32'] == '0x000400d0'
    assert im.disasm(0x14e428,0x14e42c)[0]['literal']['u32'] == '0x00010030'
    assert im.disasm(0x14e468,0x14e46c)[0]['literal']['u32'] == '0x00010066'

    converter = subtract_trace(0, [0x10,0x49,9,0xffbe,0x40,1,0xf,1,
                                    0x1f,1,0xf,1,0x1001f,0x60020,2,2,1,8,2,0x780d21])
    assert all(not x['zero'] for x in converter)
    assert not any(x['borrow'] for x in converter[13:19])
    assert converter[-1]['result'] == '0xff7ff1f0'
    filtered = subtract_trace(0, [0x10030,3,0xd,2,0xe,1,3,2,5])
    assert all(not x['zero'] for x in filtered)
    assert not any(x['borrow'] for x in (filtered[1],filtered[3],filtered[5],filtered[7]))
    assert filtered[-1]['result'] != '0x00010066'

    table = 0x6b7ee8
    keys = [im.read(table+0x14+i,1)[0] for i in range(9)]
    assert keys == [0,2,0x3e,0x41,0x42,0x47,0x48,0x4a,0x4d]
    code0_delta = (0 - 0x10020 - 0xfffefff6) & 0xffffffff
    assert code0_delta == 0xffffffea
    lo, hi = -1, 9
    probes = []
    while lo + 1 != hi:
        middle = (lo+hi)//2
        key = keys[middle]
        probes.append(dict(index=middle,key=f'0x{key:02x}',comparison='unsigned greater'))
        assert code0_delta > key
        lo = middle
    assert [p['index'] for p in probes] == [4,6,7,8]
    fallback = int.from_bytes(im.read(table+0x12,2),'little')
    assert fallback == 0x1c4
    assert 0x14f4bc+fallback == 0x14f680

    handler5 = subtract_trace(0,[0x2c,4,0x2a,2,3,3,0x1000f])
    assert all(not x['zero'] for x in handler5)
    assert handler5[-1]['result'] != '0x0007006f'
    assert ((0 - 0x400d0) & 0xffffffff) >= 0xc

    result = dict(
        scope='Visible conditional code-zero route only; no camera runtime or global alias completeness.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        code_zero=dict(converter=converter,post_converter_filter=filtered,
                       handler2=dict(delta=f'0x{code0_delta:08x}',keys=keys,probes=probes,
                                     fallback_offset=f'0x{fallback:x}',computed_target='0x0014f680'),
                       handler5=handler5,
                       dialog_range_result=f'0x{((0-0x400d0)&0xffffffff):08x}'),
        table=im.span(table,0x14+9),
        windows={
            'receiver':im.disasm(0x252e0,0x2532c),
            'constructor':im.disasm(0x14e3ac,0x14e4b4),
            'converter':im.disasm(0x14df54,0x14e054),
            'handler1':im.disasm(0x15de3c,0x15de54)+im.disasm(0x370d28,0x370d30),
            'handler2':im.disasm(0x14f47c,0x14f4bc)+im.disasm(0x14f6b0,0x14f6bc)+im.disasm(0x18e764,0x18e7b4)+im.disasm(0x14f678,0x14f684),
            'handler3':im.disasm(0x150064,0x150094),
            'handler4':im.disasm(0x150aa0,0x150ad0),
            'handler5':im.disasm(0x161ff4,0x1620a8),
            'event_callback':im.disasm(0x14de2c,0x14de48),
            'dialog_range':im.disasm(0x186018,0x186040)+im.disasm(0x18610c,0x186118),
        },
        limitations=[
            'Local zero first word and successful asynchronous ring/queue delivery are assumptions from the prior pass.',
            'Local synchronous code path and direct stores do not exclude unmodelled aliases, helper side effects or concurrent writes.',
            'Runtime GUI callback pointer, current descriptor and all gates remain unmeasured.',
            'This excludes only the known 0x186000->0x185f70 direct confirmation branch for code zero.',
        ])
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('code 0 -> handler2 default return at 0x14f680; dialog 0x400d0 range missed')


if __name__ == '__main__':
    main()
