#!/usr/bin/env python3
"""Bind the deferred-shoot gate-zero writer to the saved screen-0 lifecycle slot."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0xf6c54, 'mov', 'r5, r1'),
    (0x1492fc, 'push', '{r4, r5, r6, r7, lr}'),
    (0x149304, 'mov', 'r6, r0'),
    (0x149308, 'bl', '#0xf6c50'),
    (0x149364, 'ldr', 'r2, [pc, #0xa3c]'),
    (0x149368, 'ldr', 'r1, [r2, r0, lsl #2]'),
    (0x149374, 'ldr', 'r2, [r1]'),
    (0x149378, 'cmp', 'r5, r2'),
    (0x14937c, 'moveq', 'r7, r1'),
    (0x149384, 'cmpne', 'r0, #0x40'),
    (0x14938c, 'cmp', 'r7, #0'),
    (0x149424, 'ldr', 'r0, [r7]'),
    (0x149428, 'str', 'r7, [r6, #0x184]'),
    (0x149430, 'beq', '#0x14946c'),
    (0x14946c, 'ldr', 'r1, [r7, #0x440]'),
    (0x149474, 'movne', 'r0, r7'),
    (0x149478, 'blxne', 'r1'),
    (0x149480, 'ldr', 'r1, [r7, #0x440]'),
    (0x149488, 'movne', 'r0, r7'),
    (0x14948c, 'blxne', 'r1'),
    (0x14ba30, 'mov', 'r1, #0'),
    (0x14ba34, 'bl', '#0x1492fc'),
    (0x149fd0, 'ldr', 'r1, [pc, #-0x228]'),
    (0x149fd4, 'ldr', 'r0, [r1, #0x184]'),
    (0x14ddf4, 'bl', '#0x149fd0'),
    (0x14ddfc, 'ldr', 'r1, [r6, #0x440]'),
    (0x14de00, 'cmp', 'r1, #0'),
    (0x14de04, 'blxne', 'r1'),
    (0x1330b8, 'push', '{r1, r4, r5, r6, r7, sl, fp, lr}'),
    (0x133104, 'ldrsb', 'r0, [sl, #0x2b]'),
    (0x13310c, 'bne', '#0x13331c'),
    (0x133114, 'bl', '#0x163130'),
]


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        rows.append(row)
    assert int(im.disasm(0x149364, 0x149368)[0]['literal']['u32'], 16) == 0x61bb10
    assert int(im.disasm(0x149fd0, 0x149fd4)[0]['literal']['u32'], 16) == 0xc09bbf58
    descriptor = {}
    for index, expected_id, expected_pointer, expected_input, expected_lifecycle in [
        (1, 0, 0xc09b8088, 0x132d8c, 0x1330b8),
        (25, 0x1d00, 0xc09ccc58, 0x186118, 0),
    ]:
        slot = 0x61bb10 + 4 * index
        pointer = im.u32(slot)
        assert (pointer, im.u32(pointer), im.u32(pointer + 0x414),
                im.u32(pointer + 0x440)) == (
                    expected_pointer, expected_id, expected_input, expected_lifecycle)
        descriptor[str(index)] = dict(registry_slot=im.span(slot, 4),
                                      id=im.span(pointer, 4),
                                      input_callback=im.span(pointer + 0x414, 4),
                                      lifecycle_callback=im.span(pointer + 0x440, 4),
                                      parameter=im.span(pointer + 0x444, 4))
    calls = im.branch_candidates([0x1492fc, 0x1330b8])
    assert len(calls['0x001492fc']) == 85
    assert calls['0x001330b8'] == []
    data = dict(
        scope='Saved screen descriptor binding and two generic +0x440 call sites, with one direct caller selecting screen ID zero. No runtime screen-order or no-touch availability proof.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=rows, descriptors=descriptor,
        direct_branch_census=calls,
        observations=[
            'c09b84c8 = screen-0 descriptor c09b8088 + 0x440, holding callback 0x1330b8.',
            'screen-0 ID is 0; screen-0 input callback +0x414 is 0x132d8c.',
            'dialog 0x1d00 descriptor c09ccc58 has +0x414=0x186118 and +0x440=0.',
            '0x1492fc searches registry by requested ID, stores selected descriptor as current at manager+0x184, then conditionally invokes selected +0x440.',
            '0x14ddf4..0x14de04 invokes current descriptor +0x440 if nonzero; this slot is zero for saved dialog descriptor.',
            '0x14ba30..34 is one direct source of requested ID zero for 0x1492fc; its own trigger is not established here.',
        ],
        limitations=[
            'Saved descriptor slot identity does not establish current descriptor at runtime.',
            'The manager and registry may be mutable; if RAM is overwritten, saved values need not hold.',
            'The 85 direct callers are an A32 immediate census, not a complete reachability graph; only one ID-zero example is resolved.',
            'Switching to screen zero after RCDoShooting could dismiss or change the dialog; simultaneous state and event ordering are unmeasured.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('screen-0 lifecycle pointer and generic invocation bound verified')


if __name__ == '__main__':
    main()
