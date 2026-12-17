#!/usr/bin/env python3
"""Read-only static trace of the updater's multipart-like buffer boundary."""
import argparse
import json
import struct
from pathlib import Path

from trusted_image import Image, sha


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    im = Image()
    windows = [(0x23fc8, 0x240d4), (0x2286c, 0x22984),
               (0x226d4, 0x226e4), (0x2271c, 0x22790),
               (0x22810, 0x2286c), (0x30bae8, 0x30baf8),
               (0x18ff34, 0x18ff98), (0x11040c, 0x11041c),
               (0x1549c0, 0x154a00), (0x254e8, 0x25558),
               (0x151734, 0x1517f4)]
    decoded = [dict(start=f'0x{s:08x}', end=f'0x{e:08x}', rows=im.disasm(s, e))
               for s, e in windows]
    branches = im.branch_candidates([0x2286c, 0x226d4, 0x290d8,
                                      0x30bae8, 0x254e8, 0x10f940])
    assert [x['vma'] for x in branches['0x0002286c']] == ['0x00024028']
    assert [x['vma'] for x in branches['0x000226d4']] == ['0x00022960']
    assert '0x0002296c' in [x['vma'] for x in branches['0x0030bae8']]
    assert '0x00024090' in [x['vma'] for x in branches['0x000290d8']]
    assert '0x000240cc' in [x['vma'] for x in branches['0x000254e8']]
    assert [x['vma'] for x in branches['0x0010f940']] == ['0x0010ff8c']
    anchors = {
        0x24018: ('mov', 'r3, sp', None),
        0x2401c: ('ldr', 'r0, [r4, #4]', None),
        0x24020: ('mov', 'r2, #0x1000000', None),
        0x24024: ('mov', 'r1, #0x50000000', None),
        0x24028: ('bl', '#0x2286c', None),
        0x24088: ('ldr', 'r0, [r5, #4]', None),
        0x2408c: ('mov', 'r1, #0x50000000', None),
        0x24090: ('bl', '#0x290d8', None),
        0x240c4: ('ldr', 'r0, [r5, #8]', None),
        0x240cc: ('bl', '#0x254e8', None),
        0x22874: ('bl', '#0x182ec', None),
        0x22880: ('mov', 'fp, r1', None),
        0x22958: ('mov', 'r2, r7', None),
        0x2295c: ('mov', 'r0, #0x50000000', None),
        0x22960: ('bl', '#0x226d4', None),
        0x22964: ('ldr', 'r2, [r7]', None),
        0x22968: ('mov', 'r1, r0', None),
        0x2296c: ('bl', '#0x30bae8', None),
        0x2271c: ('add', 'r7, pc, #0x2e4', None),
        0x2272c: ('bl', '#0x18ff34', None),
        0x22764: ('ldr', 'r2, [pc, #0x2b4]', '0xc09b0800'),
        0x22768: ('ldr', 'r1, [r2, r7, lsl #2]', None),
        0x22770: ('bl', '#0x18ff34', None),
        0x22788: ('bl', '#0x1b154', None),
        0x22824: ('add', 'r1, pc, #0x1f8', None),
        0x2282c: ('bl', '#0x11040c', None),
        0x22860: ('sub', 'r1, r1, r0', None),
        0x22864: ('str', 'r1, [r2]', None),
        0x30baec: ('mov', 'r0, fp', None),
        0x30baf0: ('bl', '#0x18dbb0', None),
        0x254fc: ('ldr', 'r3, [pc, #0x6b4]', '0x80000f00'),
        0x25508: ('str', 'r0, [sp, #0x94]', None),
        0x25538: ('bl', '#0x2670c', None),
        0x2553c: ('bl', '#0x126d88', None),
    }
    audit = []
    for pc, (mnemonic, operands, literal) in anchors.items():
        row, = im.disasm(pc, pc + 4)
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal is not None:
            assert row['literal']['u32'] == literal, row
        audit.append(row)
    strings = {f'0x{pc:08x}': im.string(pc) for pc in
               (0x22a08, 0x527c94, 0x527c9f, 0x527ca5, 0x527caf, 0x527cbd)}
    assert strings['0x00022a08'] == 'Content-Disposition:'
    assert [strings[f'0x{pc:08x}'] for pc in (0x527c94, 0x527c9f, 0x527ca5, 0x527caf, 0x527cbd)] == [
        'form-data;', 'name=', 'filename=', 'Content-Type:', 'Content-Transfer-Encoding:']
    table = [struct.unpack('<I', bytes.fromhex(im.span(0xc09b0800 + 4*i, 4)['bytes_hex']))[0]
             for i in range(5)]
    assert table == [0x527c94, 0x527c9f, 0x527ca5, 0x527caf, 0x527cbd]
    delimiter = im.span(0x22a24, 5)
    assert delimiter['bytes_hex'] == '0d0a0d0a00'
    callback_word = im.span(0x154ab4, 4)
    assert callback_word['bytes_hex'] == struct.pack('<I', 0x151734).hex()
    result = dict(scope='canonical text/rodata/data only; target code not executed',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  branch_candidates=branches, exact_instruction_audit=audit,
                  marker_strings=strings, marker_table=[f'0x{x:08x}' for x in table],
                  crlf_delimiter=delimiter, callback_literal=callback_word,
                  windows=decoded)
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(status='pass', instructions=len(audit), strings=len(strings),
                          table_entries=len(table), delimiter=delimiter['bytes_hex'])))


if __name__ == '__main__':
    main()
