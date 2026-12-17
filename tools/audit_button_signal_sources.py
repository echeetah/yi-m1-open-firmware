#!/usr/bin/env python3
"""Read-only proof anchors for numeric button-event sources."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image


# Each address is checked against the SHA-verified canonical image and Capstone.
# These are deliberately selected executable anchors; nearby literal pools are data.
ANCHORS = {
    0x2f6850: ('bl', '#0x2fa7c8', None),
    0x2f6864: ('bl', '#0x2fc138', None),
    0x2fbddc: ('bl', '#0x2fa7c8', None),
    0x2fbde0: ('bl', '#0x2fa944', None),
    0x2fa7d4: ('ldr', 'r4, [pc, #-0xa4]', 0xc14616d4),
    0x2fa7e4: ('bl', '#0x311710', None),
    0x2fa804: ('mov', 'r0, #9', None),
    0x2fa808: ('bl', '#0x311710', None),
    0x2fa810: ('add', 'r2, r1, #0x214', None),
    0x2fa814: ('strh', 'r0, [r2]', None),
    0x2fa828: ('mov', 'r0, #3', None),
    0x2fa82c: ('bl', '#0x311710', None),
    0x2fa834: ('add', 'r2, r1, #0x218', None),
    0x2fa838: ('strh', 'r0, [r2]', None),
    0x2fa894: ('mov', 'r0, #5', None),
    0x2fa898: ('bl', '#0x311710', None),
    0x2fa8a0: ('add', 'r2, r1, #0x230', None),
    0x2fa8a4: ('strh', 'r0, [r2]', None),
    0x2fa8b8: ('mov', 'r0, #6', None),
    0x2fa8bc: ('bl', '#0x311710', None),
    0x2fa8c4: ('add', 'r1, r1, #0x234', None),
    0x2fa8c8: ('strh', 'r0, [r1]', None),
    0x311714: ('bl', '#0x4006fc', None),
    0x311718: ('lsl', 'r0, r0, #0xe', None),
    0x31171c: ('b', '#0x2f7924', None),
    0x4006fc: ('ldr', 'r2, [pc, #0x4c]', 0xc15abd90),
    0x40071c: ('ldr', 'r2, [pc, #0x60]', 0x301502c0),
    0x400720: ('asr', 'r1, r0, #1', None),
    0x400724: ('ldr', 'r1, [r2, r1, lsl #2]', None),
    0x40072c: ('lsr', 'r0, r0, #0x1b', None),
    0x400730: ('asr', 'r1, r1, r0', None),
    0x400734: ('lsl', 'r0, r1, #0x10', None),
    0x400738: ('lsr', 'r0, r0, #0x10', None),
    0x2fa948: ('ldr', 'r4, [pc, #-0x218]', 0xc14616d4),
    0x2fa954: ('tst', 'r1, #0x40000', None),
    0x2fa978: ('ldr', 'r0, [r0, #0x214]', None),
    0x2fa998: ('bl', '#0x2fa8d0', None),
    0x2fa9a0: ('ldr', 'r0, [r0, #0x1f8]', None),
    0x2fa9a4: ('lsl', 'r1, r0, #0x16', None),
    0x2fa9a8: ('lsl', 'r0, r0, #0x17', None),
    0x2fa9b0: ('cmp', 'r1, r0, lsr #31', None),
    0x2fa9b4: ('beq', '#0x2fa9d4', None),
    0x2fa9bc: ('mov', 'r0, #0x6f', None),
    0x2fa9c0: ('bl', '#0x2f6b60', None),
    0x2faa00: ('ldr', 'r0, [r0, #0x218]', None),
    0x2faa20: ('bl', '#0x2fa8d0', None),
    0x2faa28: ('ldr', 'r0, [r0, #0x200]', None),
    0x2faa2c: ('lsl', 'r1, r0, #0x16', None),
    0x2faa30: ('lsl', 'r0, r0, #0x17', None),
    0x2faa38: ('cmp', 'r1, r0, lsr #31', None),
    0x2faa3c: ('beq', '#0x2faa5c', None),
    0x2faa44: ('mov', 'r0, #0x70', None),
    0x2faa48: ('bl', '#0x2f6b60', None),
    0x2f6b68: ('bl', '#0x309e70', None),
    0x2f6b70: ('ldr', 'ip, [pc, #0x39c]', 0x02018004),
    0x2f6b74: ('subs', 'r0, r0, #0x65', None),
    0x2f6d70: ('add', 'r2, ip, #2', None),
    0x2f6d78: ('add', 'r2, ip, #1', None),
    0x2f6da8: ('blne', '#0x2f6070', None),
    0x309e70: ('mov', 'r2, #0', None),
    0x309e74: ('str', 'r2, [sp]', None),
    0x309e78: ('mov', 'pc, lr', None),
    0x2fc140: ('ldr', 'r0, [pc, #0x5ec]', 0x0201805d),
    0x2fc148: ('str', 'r0, [r1, #0x290]', None),
    0x2fc168: ('ldr', 'ip, [pc, #0x5c8]', 0x0201805e),
    0x2fc170: ('str', 'ip, [r1, #0x2a4]!', None),
    0x2faa60: ('add', 'r1, r0, #0x290', None),
    0x2faa64: ('ldr', 'r0, [r0, #0x230]', None),
    0x2faa70: ('bl', '#0x2fa50c', None),
    0x2faa78: ('add', 'r1, r0, #0x2a4', None),
    0x2faa7c: ('ldr', 'r0, [r0, #0x234]', None),
    0x2faa8c: ('b', '#0x2fa50c', None),
    0x2fa524: ('ldrh', 'r3, [r3, #4]', None),
    0x2fa540: ('cmp', 'r2, r3', None),
    0x2fa544: ('strbne', 'r2, [r1, #0xf]', None),
    0x2fa558: ('ldrb', 'r2, [r1, #0x11]', None),
    0x2fa570: ('cmp', 'r0, r2', None),
    0x2fa580: ('strbne', 'r3, [r1, #0x10]', None),
    0x2fa584: ('ldrne', 'r3, [r1]', None),
    0x2fa590: ('str', 'r3, [sp]', None),
    0x2fa594: ('ldrb', 'r3, [sp]', None),
    0x2fa598: ('ldrb', 'r2, [sp, #1]', None),
    0x2fa59c: ('ldrb', 'r1, [sp, #2]', None),
    0x2fa5a0: ('ldrb', 'r0, [sp, #3]', None),
    0x2fa5a4: ('bl', '#0x2f6070', None),
    0x2fa8d0: ('ldr', 'r3, [r2, #4]', None),
    0x2fa934: ('lsleq', 'r0, r0, #0x1f', None),
    0x2fa938: ('orreq', 'r1, r1, r0, lsr #22', None),
    0x2fa93c: ('streq', 'r1, [r2, #4]', None),
    0x2f8224: ('ldr', 'r3, [pc, #0x8c0]', 0x0201805d),
    0x2f8230: ('bl', '#0x2f6db4', None),
    0x2f823c: ('ldr', 'r3, [pc, #0x8b0]', 0x0201805e),
    0x2f8248: ('bl', '#0x2f6db4', None),
}


def occurrences(im, word):
    needle = struct.pack('<I', word)
    out = {}
    for name, blob in im.blobs.items():
        offsets = []
        pos = 0
        while True:
            pos = blob.find(needle, pos)
            if pos < 0:
                break
            offsets.append(f'0x{BASES[name] + pos:08x}')
            pos += 1
        out[name] = offsets
    return out


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for a, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), hex(a)
        if literal is not None:
            assert int(row['literal']['u32'], 16) == literal, hex(a)
        rows.append(row)
    calls = im.branch_candidates([0x2fa944, 0x2fc138, 0x2fa50c, 0x2f6b60])
    assert [x['vma'] for x in calls['0x002fa944']] == ['0x002fbde0']
    assert [x['vma'] for x in calls['0x002fc138']] == ['0x002f6864']
    assert [x['vma'] for x in calls['0x002fa50c']] == [
        '0x002faa70', '0x002faa8c', '0x002fbd5c', '0x002fbd74']
    assert '0x002fa9c0' in [x['vma'] for x in calls['0x002f6b60']]
    assert '0x002faa48' in [x['vma'] for x in calls['0x002f6b60']]
    words = {f'0x{w:08x}': occurrences(im, w) for w in (0x0201805d, 0x0201805e)}
    assert words['0x0201805d']['text'] == ['0x002f8aec', '0x002fc734']
    assert words['0x0201805e']['text'] == ['0x002f8af4', '0x002fc738']
    assert all(not v for w in words.values() for n, v in w.items() if n != 'text')
    channels = {}
    for n in (3, 5, 6, 9):
        channels[str(n)] = {'mmio_word': f'0x{0x301502c0 + 4*(n//2):08x}',
                            'halfword': 'high' if n & 1 else 'low'}
    assert im.read(0x85caa8, 2) == b'\xff\xff'  # calibration: mask is rodata, not MMIO
    result = {
        'classification': 'static conditional paths; camera untested',
        'anchors': rows,
        'direct_branch_candidates': calls,
        'aligned_words': words,
        'channel_mmio_formula': '0x301502c0 + 4*(channel//2), halfword selected by channel parity',
        'channel_mmio_addresses': channels,
        'rodata_mask_0x85caa8': im.span(0x85caa8, 2),
        'limitations': [
            'Literal occurrences do not by themselves prove production; 0x2f8224/0x2f823c call FIFO removal.',
            'The channel-to-physical-button mapping, mode state, thresholds and runtime RAM values are unobserved.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + '\n')
    print(f'checked {len(rows)} ARM anchors, four caller sets and two word scans')


if __name__ == '__main__':
    main()
