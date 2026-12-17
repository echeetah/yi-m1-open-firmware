#!/usr/bin/env python3
"""Bounded, read-only literal/string search in canonical YI M1 decoded sections."""
import argparse
import json
from pathlib import Path
import re
import struct
from trusted_image import Image, BASES, sha


def occurrences(blob, needle):
    at = 0
    while (at := blob.find(needle, at)) >= 0:
        yield at
        at += 1


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    a.output.mkdir(parents=True)
    im = Image()
    values = [0xc1574840, 0xc1574844, 0xc1574848, 0x49455040,
              0x005de178, 0x2082, 0x2083, 0x2350d4, 0x2358f0,
              0x23496c, 0x9c00, 0x006b82e4, 0x006b82f2]
    words = {}
    for value in values:
        needle = struct.pack('<I', value)
        rows = []
        for name, blob in im.blobs.items():
            for off in occurrences(blob, needle):
                rows.append(dict(section=name, address=f'0x{BASES[name]+off:08x}',
                                 offset=f'0x{off:08x}', aligned=off % 4 == 0))
        words[f'0x{value:08x}'] = rows
    needles = [b'FIRMWARE.BIN', b'FIRMWARE', b'@VRI', b'PURENAND',
               b'@HDI', b'PTBL', b'NPROG', b'FONTDATA', b'.BIN',
               b'.bin', b'.IMG', b'.img', b'UPDATE', b'UPGRADE',
               b'LENS_FW.lin', b'.lin']
    strings = {}
    for needle in needles:
        rows=[]
        for name, blob in im.blobs.items():
            for off in occurrences(blob, needle):
                start=max(0,off-32);end=min(len(blob),off+len(needle)+64)
                context=blob[start:end]
                rows.append(dict(section=name, address=f'0x{BASES[name]+off:08x}',
                                 offset=f'0x{off:08x}', context_hex=context.hex(),
                                 context_ascii=''.join(chr(b) if 32<=b<127 else '.' for b in context)))
        strings[needle.decode()] = rows
    paths=[]
    for name, blob in im.blobs.items():
        for match in re.finditer(rb'\\[A-Za-z0-9_./-]{1,64}\x00', blob):
            paths.append(dict(section=name,
                              address=f'0x{BASES[name]+match.start():08x}',
                              ascii=match.group()[:-1].decode('ascii')))
    result=dict(manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                tool_sha256=sha(Path(__file__).read_bytes()),
                scope='exact byte/word searches in trusted text, rodata, data only; strings alone do not establish file formats',
                words=words, strings=strings, nul_terminated_backslash_paths=paths)
    (a.output/'scan.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:len(v) for k,v in words.items()}))
    print(json.dumps({k:len(v) for k,v in strings.items()}))
    print(json.dumps(dict(backslash_paths=len(paths))))


if __name__=='__main__':
    main()
