#!/usr/bin/env python3
"""Bounded, read-only PTBL init xrefs/gates and updater-name scan.

This reads the trusted decoded sections. It does not execute target instructions.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from trusted_image import BASES, Image, sha


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    im = Image()
    targets = [0x3131f8, 0x2331fc, 0x2350d4, 0x2358f0, 0x23496c,
               0x235bc0, 0x235c14, 0x234b88]
    branches = im.branch_candidates(targets)
    windows = [
        (0x3131f0, 0x31328c), (0x311b78, 0x311bf0),
        (0x30cd30, 0x30cd60), (0x2331fc, 0x233274),
        (0x2350d4, 0x235124), (0x2358f0, 0x235944),
        (0x235bc0, 0x235ca0), (0x23496c, 0x2349b8),
        (0x234b48, 0x234c48), (0x235c90, 0x235d20),
        (0x10fbe4, 0x10fc50),
    ]
    disassembly = [dict(start=f'0x{s:08x}', end=f'0x{e:08x}', rows=im.disasm(s,e)) for s,e in windows]
    words = {}
    for value in (0xc1574840, 0x2082, 0x2083, 0x2089):
        word = struct.pack('<I', value)
        hits = []
        for name, blob in im.blobs.items():
            at = 0
            while (at := blob.find(word, at)) != -1:
                hits.append(dict(section=name, vma=f'0x{BASES[name]+at:08x}',
                                 decoded_offset=f'0x{at:08x}', aligned=(at % 4 == 0)))
                at += 1
        words[f'0x{value:08x}'] = hits
    names = []
    for name, blob in im.blobs.items():
        for match in re.finditer(rb'\\[A-Za-z0-9_./-]{1,64}\x00', blob):
            value = match.group()[:-1].decode('ascii')
            if re.search(r'firm|lens|upd|boot|\.(?:bin|lin|img|fw|rom)$', value, re.I):
                names.append(dict(section=name, vma=f'0x{BASES[name]+match.start():08x}', value=value))
    assert im.string(0x006b82e4) == '\\FIRMWARE.BIN'
    assert im.string(0x006b82f2) == '\\LENS_FW.lin'
    assert any(x['value']=='\\FIRMWARE.BIN' for x in names)
    assert any(x['value']=='\\LENS_FW.lin' for x in names)
    result = dict(scope='canonical text/rodata/data only; direct ARM branches and ASCII backslash paths are incomplete searches',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  branch_candidates=branches, exact_words=words,
                  calibrated_file_names=names, windows=disassembly)
    a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status='pass',branch_counts={k:len(v) for k,v in branches.items()},
                          exact_ptbl_words=len(words['0xc1574840']), calibrated_file_names=len(names))))


if __name__=='__main__':
    main()
