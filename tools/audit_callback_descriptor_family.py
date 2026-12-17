#!/usr/bin/env python3
"""Inventory rodata six-word rows shaped like the 0x85ca60 callbacks."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['rodata']
    base = BASES['rodata']
    text_end = BASES['text']+len(im.blobs['text'])
    rows=[]
    for off in range(0,len(blob)-23,4):
        words=struct.unpack_from('<6I',blob,off)
        if words[0] != 0xffff or not BASES['text'] <= words[1] < text_end:
            continue
        if words[2:5] != (0,0,0):
            continue
        if words[5] and not BASES['text'] <= words[5] < text_end:
            continue
        rows.append({'vma':f'0x{base+off:08x}',
                     'callback':f'0x{words[1]:08x}',
                     'tail':f'0x{words[5]:08x}'})
    groups=[]
    for row in rows:
        a=int(row['vma'],16)
        if not groups or a-int(groups[-1][-1]['vma'],16)!=0x18:
            groups.append([])
        groups[-1].append(row)
    result={'scope':'All aligned .rodata six-word rows matching {0xffff,.text,0,0,0,.text-or-zero}; syntax-only, no registration or reachable-code proof.',
            'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
            'tool_sha256':sha(Path(__file__).read_bytes()),
            'rows':rows,'groups':groups}
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(rows)} rows in {len(groups)} contiguous groups')
    for group in groups:
        print(group[0]['vma'],len(group),group[0]['callback'],group[-1]['callback'])


if __name__=='__main__':main()
