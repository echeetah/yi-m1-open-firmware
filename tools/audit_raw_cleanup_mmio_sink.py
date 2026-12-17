#!/usr/bin/env python3
"""Read-only audit of the common MMIO sink after raw cleanup event mapping."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2ef2dc, 'mov', 'r0, #9'),
    (0x2ef2e0, 'bl', '#0x407a74'),
    (0x2ef2e8, 'bne', '#0x2ef308'),
    (0x2ef308, 'bl', '#0x408828'),
    (0x2ef30c, 'b', '#0x2ef25c'),
    (0x2ef350, 'mov', 'r0, #1'),
    (0x2ef354, 'str', 'r0, [r4, #0x1c]'),
    (0x2ef358, 'mov', 'r0, #0xa'),
    (0x2ef35c, 'bl', '#0x407a74'),
    (0x2ef364, 'bne', '#0x2ef390'),
    (0x2ef390, 'bl', '#0x408828'),
    (0x2ef398, 'b', '#0x2ef45c'),
    (0x407a74, 'ldr', 'ip, [pc, #0xc8c]', 0xc09f72b8),
    (0x407a78, 'str', 'r0, [ip]'),
    (0x407a80, 'bx', 'lr'),
    (0x408828, 'str', 'lr, [sp, #-4]!'),
    (0x408870, 'pop', '{lr}'),
    (0x408874, 'b', '#0x408878'),
    (0x408878, 'b', '#0x40887c'),
    (0x40887c, 'ldr', 'r2, [pc, #0xf0]', 0x30151000),
    (0x408880, 'and', 'r1, r1, #0xff'),
    (0x408884, 'str', 'r1, [r2, r0, lsl #2]'),
    (0x408888, 'bx', 'lr'),
    (0x2efaf8, 'str', 'r5, [r4, #0x2c]'),
    (0x2efafc, 'str', 'r5, [r4, #0x30]'),
    (0x2efb00, 'str', 'r5, [r4, #0x34]'),
    (0x2efb04, 'mov', 'pc, lr'),
]

PAIRS = [(0x2b, 1), (0x2c, 1), (0x44, 0x39),
         (0x42, 0), (0x43, 0), (0x3d, 0)]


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
    calls = im.disasm(0x408828, 0x408875)
    actual = []
    for row in calls:
        if row['mnemonic'] == 'bl':
            assert row['operands'] == '#0x408878', row
            actual.append(row['vma'])
    assert actual == [f'0x{a:08x}' for a in (0x408834, 0x408840, 0x40884c,
                                             0x408858, 0x408864)]
    assert len(PAIRS) == len(actual) + 1  # final tail-branch writes the sixth pair
    for (index, value), start in zip(PAIRS, (0x40882c, 0x408838, 0x408844,
                                             0x408850, 0x40885c, 0x408868)):
        a, b = im.disasm(start, start + 8)
        v = str(value) if value < 10 else hex(value)
        i = str(index) if index < 10 else hex(index)
        assert (a['mnemonic'], a['operands']) == ('mov', f'r1, #{v}')
        assert (b['mnemonic'], b['operands']) == ('mov', f'r0, #{i}')
    result = dict(
        scope='Common 0x408828 direct MMIO sink for selected sl=0 raw-cleanup cases, saved A32 only.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        case_9=im.disasm(0x2ef2d8, 0x2ef310),
        case_10_11_14=im.disasm(0x2ef350, 0x2ef39c),
        ram_status_setter=im.disasm(0x407a74, 0x407a84),
        common_mmio_body=im.disasm(0x408828, 0x40888c),
        mmio_writes=[dict(index=index, value=value, address=f'0x{0x30151000+4*index:08x}')
                     for index, value in PAIRS],
        limitations=[
            'The code path is conditional on reaching the selected cases with sl=0; no live state is observed.',
            'The meaning of 0x30151000 and external hardware effects are not inferred.',
            'Earlier 0x2ef0f4 helpers, later common exits, and asynchronous effects are outside this local sink.',
            'No physical-button to GUI_event bridge is established.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('raw cleanup MMIO sink verified')


if __name__ == '__main__':
    main()
