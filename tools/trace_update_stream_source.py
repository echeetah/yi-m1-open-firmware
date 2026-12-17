#!/usr/bin/env python3
"""Static, bounded provenance of the updater's input buffer and file boundary."""
import argparse
import json
from pathlib import Path

from trusted_image import Image, sha


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    im = Image()
    windows = [(0x1549b8, 0x154a00), (0x20db4, 0x20df4),
               (0x23fc8, 0x240d4), (0x228a0, 0x22920),
               (0x291dc, 0x29220), (0x34f428, 0x34f434),
               (0x353928, 0x353964), (0x3535a8, 0x3535d0),
               (0x353658, 0x3536c0), (0x3124cc, 0x3124d8),
               (0x42d250, 0x42d288), (0x2fdd78, 0x2fddd4),
               (0x2fde80, 0x2fde88), (0x2fdf08, 0x2fdf14),
               (0xf0718, 0xf0754), (0x326e48, 0x326e54),
               (0x315380, 0x315450)]
    decoded = [dict(start=f'0x{s:08x}', end=f'0x{e:08x}', rows=im.disasm(s, e))
               for s, e in windows]
    targets = [0x20db4, 0x2286c, 0x34f428, 0x353928,
               0x42d284, 0x2fde80, 0x2fdd78, 0x290d8,
               0xf0718, 0x315380]
    branches = im.branch_candidates(targets)
    def callers(t):
        return {int(x['vma'], 16) for x in branches[f'0x{t:08x}']}
    assert 0x24000 in callers(0x20db4)
    assert callers(0x2286c) == {0x24028}
    assert callers(0x34f428) == {0x22910}
    assert callers(0x353928) == {0x34f42c}
    assert 0x353674 in callers(0x42d284)
    assert 0x42d258 in callers(0x2fde80)
    assert 0x2fde84 in callers(0x2fdd78)
    assert 0x24090 in callers(0x290d8)
    assert 0x291fc in callers(0xf0718)
    assert 0xf0748 in callers(0x315380)
    anchors = {
        0x1549d4: ('stm', 'sp, {r4, ip, lr}', None),
        0x23fdc: ('ldrne', 'r1, [r5]', None),
        0x23ffc: ('mov', 'r0, r4', None),
        0x24000: ('bl', '#0x20db4', None),
        0x24004: ('mov', 'r4, r0', None),
        0x2401c: ('ldr', 'r0, [r4, #4]', None),
        0x24020: ('mov', 'r2, #0x1000000', None),
        0x24024: ('mov', 'r1, #0x50000000', None),
        0x24028: ('bl', '#0x2286c', None),
        0x20dc0: ('ldr', 'r3, [pc, #0x3dc]', '0xc1411168'),
        0x20dc4: ('mov', 'r0, #0x2c', None),
        0x20dc8: ('mla', 'r0, r2, r0, r3', None),
        0x20dcc: ('ldr', 'r3, [r0, #0x10]', None),
        0x20dd8: ('ldr', 'r3, [r0, #8]', None),
        0x20ddc: ('cmp', 'r3, r1', None),
        0x20de0: ('bxeq', 'lr', None),
        0x20de8: ('cmp', 'r2, #0x40', None),
        0x228ac: ('ldr', 'r5, [pc, #0x17c]', '0xc14e11fc'),
        0x228b0: ('add', 'r2, r1, #0x50000000', None),
        0x228c0: ('str', 'r2, [sp, #0x30]', None),
        0x22904: ('add', 'r2, sp, #0x24', None),
        0x22908: ('add', 'r1, sp, #0x30', None),
        0x2290c: ('mov', 'r0, r8', None),
        0x22910: ('bl', '#0x34f428', None),
        0x34f42c: ('bl', '#0x353928', None),
        0x353928: ('cmp', 'r0, #0', None),
        0x353954: ('ldr', 'r3, [r0, #0xbc]', None),
        0x35395c: ('bne', '#0x3536c0', None),
        0x353960: ('b', '#0x3535a8', None),
        0x3124cc: ('mov', 'r6, r1', None),
        0x3124d0: ('mov', 'r4, r0', None),
        0x353658: ('ldr', 'r7, [r4, #0x4c]', None),
        0x35365c: ('ldr', 'r0, [r6, #4]', None),
        0x353664: ('movlo', 'r7, r0', None),
        0x353668: ('ldr', 'r0, [r6]', None),
        0x35366c: ('ldr', 'r1, [r4, #0x54]', None),
        0x353670: ('mov', 'r2, r7', None),
        0x353674: ('bl', '#0x42d284', None),
        0x42d284: ('b', '#0x42d250', None),
        0x42d258: ('bl', '#0x2fde80', None),
        0x2fde84: ('b', '#0x2fdd78', None),
        0x2fdf08: ('mov', 'r4, r1', None),
        0x2fdd8c: ('mov', 'r6, r0', None),
        0x2fdda4: ('mov', 'r1, r4', None),
        0x2fdda8: ('mov', 'r2, r6', None),
        0x2fddb8: ('ldrblt', 'r7, [r1], #1', None),
        0x2fddbc: ('strblt', 'r7, [r2], #1', None),
        0x290e0: ('mov', 'sl, r2', None),
        0x290ec: ('mov', 'r7, r1', None),
        0x291f0: ('mov', 'r2, sl', None),
        0x291f4: ('ldr', 'r0, [sp]', None),
        0x291f8: ('mov', 'r1, r7', None),
        0x291fc: ('bl', '#0xf0718', None),
        0xf0720: ('mov', 'r6, r2', None),
        0xf0740: ('bl', '#0x326e48', None),
        0xf0748: ('bl', '#0x315380', None),
        0x326e48: ('mov', 'r2, r6', None),
        0x326e4c: ('mov', 'r1, r5', None),
    }
    audit = []
    for pc, (mnemonic, operands, literal) in anchors.items():
        row, = im.disasm(pc, pc + 4)
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal is not None:
            assert row['literal']['u32'] == literal, row
        audit.append(row)
    out = dict(scope='canonical decoded sections; direct A32 branches and fixed windows, no target execution',
               manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
               tool_sha256=sha(Path(__file__).read_bytes()),
               branches=branches, exact_instruction_audit=audit, windows=decoded)
    a.output.write_text(json.dumps(out, indent=2) + '\n')
    print(json.dumps(dict(status='pass', audited_instructions=len(audit),
                          direct_2286c_callers=len(callers(0x2286c)),
                          direct_34f428_callers=len(callers(0x34f428)))))


if __name__ == '__main__':
    main()
