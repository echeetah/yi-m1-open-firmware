#!/usr/bin/env python3
"""Read-only census of direct edges and absolute words into 0x2f6b60 body.

This is an encoding census, not a disassembler reachability proof.  Every
section is admitted only after trusted_image verifies its saved SHA-256.
"""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


START = 0x002f6b60
END = 0x002f6db4  # exclusive; next function starts with PUSH here


def direct_edges(im):
    result = []
    blob = im.blobs['text']
    for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob) & ~3])):
        if word & 0x0e000000 != 0x0a000000:
            continue
        source = BASES['text'] + index * 4
        signed = word & 0x00ffffff
        if signed & 0x00800000:
            signed -= 0x01000000
        if word >> 28 == 15:
            # ARM BLX immediate: bit 24 supplies target bit 1.
            target = (source + 8 + signed * 4 + ((word >> 23) & 2)) & 0xffffffff
            kind = 'BLX_imm'
        else:
            target = (source + 8 + signed * 4) & 0xffffffff
            kind = 'BL' if word & 0x01000000 else 'B'
        if START <= target < END:
            row = im.disasm(source, source + 4)[0]
            result.append(dict(source=f'0x{source:08x}', target=f'0x{target:08x}',
                               encoding_kind=kind, source_inside_body=START <= source < END,
                               instruction=row))
    return result


def absolute_words(im):
    result = []
    for section, blob in im.blobs.items():
        for index, (value,) in enumerate(struct.iter_unpack('<I', blob[:len(blob) & ~3])):
            if START <= value < END:
                result.append(dict(section=section, vma=f'0x{BASES[section]+index*4:08x}',
                                   decoded_file_offset=f'0x{index*4:08x}',
                                   value=f'0x{value:08x}',
                                   bytes_hex=blob[index*4:index*4+4].hex()))
    return result


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    assert (im.disasm(START, START + 4)[0]['mnemonic'],
            im.disasm(END, END + 4)[0]['mnemonic']) == ('push', 'push')
    edges = direct_edges(im)
    entry_edges = [x for x in edges if x['target'] == f'0x{START:08x}']
    assert len(entry_edges) == 17
    words = absolute_words(im)
    assert not any(x['value'] == f'0x{START:08x}' for x in words)
    positive = im.branch_candidates([0x2f6b60])['0x002f6b60']
    assert {x['source'] for x in entry_edges} == {x['vma'] for x in positive}
    result = dict(scope='Aligned A32 direct B/BL/BLX immediate target and aligned '
                        '32-bit absolute-word census in SHA-verified .text/.rodata/.data; '
                        'no CFG reachability or computed/relative-pointer exclusion.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  body=dict(start=f'0x{START:08x}', end_exclusive=f'0x{END:08x}',
                            first=im.disasm(START, START + 4)[0],
                            next_function=im.disasm(END, END + 4)[0]),
                  section_lengths={k: len(v) for k, v in im.blobs.items()},
                  direct_edges=edges, aligned_absolute_words=words,
                  counts=dict(entry_direct=len(entry_edges),
                              interior_direct_external=sum(x['target'] != f'0x{START:08x}' and not x['source_inside_body'] for x in edges),
                              interior_absolute_words=sum(x['value'] != f'0x{START:08x}' for x in words)),
                  limitations=['An A32 branch encoding can occur in embedded data; ownership and reachability need separate proof.',
                               'Unaligned saved words, PC-relative tables, ADR/arithmetic, register BLX/BX, runtime writes, Thumb or other loaded components are not excluded.',
                               'A direct interior edge does not by itself establish register arguments or a valid stack frame.'])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(result['counts'], sort_keys=True))


if __name__ == '__main__':
    main()
