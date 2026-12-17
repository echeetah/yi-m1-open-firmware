#!/usr/bin/env python3
"""Trace the bounded 0x6eb44 return to the immediate raw dispatcher sink."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x6eb64, 'mov', 'r0, #0'),
    (0x6eb68, 'popne', '{r4, r5, r6, r7, sl, pc}'),
    (0x6ec4c, 'mov', 'r0, #2'),
    (0x6ec50, 'pop', '{r4, r5, r6, r7, sl, pc}'),
    (0x6ecc8, 'b', '#0x11cc8'),
    (0x11cc8, 'mov', 'r0, #0'),
    (0x6ed80, 'bl', '#0x6eb44'),
    (0x6ed60, 'mov', 'r4, r0'),
    (0x6ee04, 'b', '#0xe2e8'),
    (0xe2e8, 'mov', 'r0, r4'),
    (0x1ecdc, 'ldr', 'r1, [pc, #0x150]'),
    (0x1ecf4, 'blx', 'r2'),
    (0x1ecf8, 'ldr', 'r3, [pc, #0x138]'),
    (0x1ed08, 'subs', 'sl, r0, #1'),
    (0x1ed0c, 'blo', '#0x1ed24'),
    (0x1ed10, 'beq', '#0x1ed34'),
    (0x1ed1c, 'blo', '#0x1ed44'),
    (0x1ed2c, 'strh', 'r1, [r0, r3]'),
    (0x1ed34, 'strh', 'r6, [r7, r3]'),
    (0x1ed44, 'strh', 'r6, [ip, r3]'),
    (0x1ed48, 'mov', 'r0, #1'),
    (0x1ed4c, 'str', 'r0, [r4, r5, lsl #2]'),
    (0x1ed50, 'mov', 'r0, #8'),
    (0x1ed60, 'bl', '#0x1e7c8'),
    (0x1e7d0, 'bl', '#0x3fdee0'),
    (0x3fdee0, 'mov', 'r6, r0'),
    (0x1e7f0, 'cmp', 'r7, #2'),
    (0x1ea3c, 'tst', 'r6, #8'),
    (0x1ea44, 'bl', '#0x1ef30'),
    (0x1ea48, 'bl', '#0x1eec4'),
    (0x1ef30, 'mov', 'r0, r4'),
    (0x1ef34, 'mov', 'r1, #0x20'),
    (0x1eec8, 'bl', '#0x19580c'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        anchors.append(row)
    assert int(im.disasm(0x1ecdc, 0x1ece0)[0]['literal']['u32'], 16) == 0xc140f3fc
    assert int(im.disasm(0x1ecf8, 0x1ecfc)[0]['literal']['u32'], 16) == 0xc140f51c
    windows = [
        dict(label='raw_callback_sink', start='0x0001ecf0', end_exclusive='0x0001ed64',
             rows=im.disasm(0x1ecf0, 0x1ed64)),
        dict(label='status_8_handler', start='0x0001ea28', end_exclusive='0x0001ea50',
             rows=im.disasm(0x1ea28, 0x1ea50)),
    ]
    data = dict(
        scope='Immediate saved-A32 consumer of the 0x6eccc->0x6eb44 result; no runtime button or GUI-event inference.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors, windows=windows,
        derived={
            'bounded_0x6eb44_exits': [0, 2],
            'slot_base': '0xc140f3fc', 'slot_stride': '0x90',
            'raw_halfword_state_base': '0xc140f51c',
            'result_0': 'clear state halfword at base+4*slot; no 0x1e7c8 call in this case',
            'result_2': 'store raw halfword at base+4*slot; call 0x1e7c8 with r0=8, r1=0, r2=slot',
            'inside_0x1e7c8': 'r6 receives r0=8 via 0x3fdee0; if later gates reach 0x1ea3c, the #8 test selects 0x1ef30 then 0x19580c with r1=0x20',
        },
        limitations=[
            'The 0x6eb44 return-set relies on the previously audited computed-jump table and this local code; it does not describe every path of 0x6eccc.',
            '0x1e7c8 has many conditions and side effects; reaching the later #8 branch in a live run is not established.',
            'This state halfword and the 0x19580c bit operation have not been identified as the GUI_event object or code 0x400d0/1.',
            'Active RAM callback, raw halfword, screen, gates, and descriptor are unmeasured.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('raw callback return->dispatcher immediate sink verified')


if __name__ == '__main__':
    main()
