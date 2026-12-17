#!/usr/bin/env python3
"""Calibrated aligned-literal census and byte anchors for three dialog gates."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


TARGETS = (0xc09cd0a8, 0xc15579d8, 0xc15579dc, 0xc15579d4)
ANCHORS = {
    0x1859c4: ('ldr', 'ip, [pc, #0x8b8]'),
    0x1859fc: ('bl', '#0x1863e8'),
    0x1863e8: ('ldr', 'r0, [ip]'),
    0x1863f0: ('mov', 'pc, lr'),
    0x185a20: ('mov', 'r0, #0'),
    0x185a28: ('str', 'r0, [ip]'),
    0x185a1c: ('bne', '#0x185a5c'),
    0x185c3c: ('ldr', 'r6, [pc, #0x638]'),
    0x185c50: ('ldr', 'r0, [r6]'),
    0x185c54: ('bl', '#0x186a08'),
    0x185c58: ('bne', '#0x185dac'),
    0x185cb0: ('bhs', '#0x185cec'),
    0x185ce0: ('mov', 'r0, #1'),
    0x185ce4: ('str', 'r0, [r6, #4]'),
    0x185ce8: ('b', '#0x185d0c'),
    0x185d0c: ('ldr', 'r0, [pc, #0x588]'),
    0x185d10: ('bl', '#0x1859bc'),
    0x185f74: ('ldr', 'r1, [pc, #0x33c]'),
    0x186020: ('ldr', 'r5, [pc, #0x290]'),
    0x1860bc: ('cmp', 'r2, r0'),
    0x1860c0: ('bl', '#0xff27c'),
    0x1860c4: ('str', 'r2, [r5]'),
    0xff27c: ('moveq', 'r2, #1'),
    0xff280: ('movne', 'r2, #2'),
    0x186338: ('ldr', 'r0, [pc, #-0xc4]'),
    0x18633c: ('str', 'r6, [r0]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    exact_words = {f'0x{t:08x}': [] for t in TARGETS}
    for section, blob in im.blobs.items():
        for offset in range(0, len(blob) - 3, 4):
            value = struct.unpack_from('<I', blob, offset)[0]
            key = f'0x{value:08x}'
            if key in exact_words:
                exact_words[key].append(im.span(BASES[section] + offset, 4))
    readers = {f'0x{t:08x}': [] for t in TARGETS}
    text = im.blobs['text']
    for offset in range(0, len(text) - 3, 4):
        word = struct.unpack_from('<I', text, offset)[0]
        # A32 immediate, pre-indexed word LDR from PC; U can be positive/negative.
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        address = BASES['text'] + offset
        literal = address + 8 + (word & 0xfff) * (1 if word & (1 << 23) else -1)
        try:
            value = im.u32(literal)
        except ValueError:
            continue
        key = f'0x{value:08x}'
        if key in readers:
            readers[key].append({'instruction': im.disasm(address, address + 4)[0],
                                 'literal': im.span(literal, 4)})
    # Positive controls: known pointer and its two PC-relative consumers.
    assert [r['vma'] for r in exact_words['0xc09cd0a8']] == ['0x001862b8']
    assert [r['instruction']['vma'] for r in readers['0xc09cd0a8']] == [
        '0x00185f74', '0x00186020']
    assert [r['vma'] for r in exact_words['0xc15579d8']] == ['0x0018627c']
    assert [r['vma'] for r in exact_words['0xc15579dc']] == ['0x00186284']
    checked = []
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        checked.append(row)
    result = {
        'scope': 'All aligned 32-bit words in three trusted sections and all A32 PC-relative word LDR encodings in text; direct byte anchors, not full alias/CFG census',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'exact_words': exact_words,
        'pc_relative_readers': readers,
        'anchors': checked,
        'derived_addresses': {
            '0xc15579d8_plus_4': '0xc15579dc',
            '0xc15579d4_plus_4': '0xc15579d8',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f"checked {len(checked)} anchors; exact literals " +
          ', '.join(f'{k}:{len(v)}' for k, v in exact_words.items()))


if __name__ == '__main__':
    main()
