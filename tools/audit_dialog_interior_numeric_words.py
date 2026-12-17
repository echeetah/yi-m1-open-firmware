#!/usr/bin/env python3
"""Classify residual numeric matches in saved GUI-interior pointer census."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


VALUES = (0x253cd,0x1861a2,0x1861b2)


def main():
    dest=Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im=Image()
    hits=[]
    for section in ('rodata','data'):
        blob=im.blobs[section]
        for index,(word,) in enumerate(struct.iter_unpack('<I',blob[:len(blob)//4*4])):
            if word not in VALUES: continue
            address=BASES[section]+index*4
            hits.append(dict(section=section,carrier=f'0x{address:08x}',
                             word=f'0x{word:08x}',span=im.span(address,4)))
    counts={f'0x{value:08x}':sum(int(h['word'],16)==value for h in hits) for value in VALUES}
    assert counts=={'0x000253cd':9,'0x001861a2':3,'0x001861b2':1}
    assert all(h['section']=='rodata' for h in hits)

    numeric=[]
    center=next(int(h['carrier'],16) for h in hits if h['word']=='0x000253cd')
    reference=[im.u32(center+i*4) for i in range(-12,13)]
    assert len(reference)==25 and all(a<b for a,b in zip(reference,reference[1:]))
    assert reference[0]==0x7bb2 and reference[12]==0x253cd and reference[-1]==0x58303
    for hit in hits:
        if hit['word']!='0x000253cd': continue
        address=int(hit['carrier'],16)
        sequence=[im.u32(address+i*4) for i in range(-12,13)]
        if sequence==reference: orientation='ascending'
        elif sequence==reference[::-1]: orientation='descending'
        else: raise AssertionError((hex(address),sequence))
        numeric.append(dict(carrier=hit['carrier'],orientation=orientation,
                            window=im.span(address-48,100),values=[f'0x{x:08x}' for x in sequence]))
    assert sum(x['orientation']=='ascending' for x in numeric)==6
    assert sum(x['orientation']=='descending' for x in numeric)==3

    misaligned=[]
    for hit in hits:
        value=int(hit['word'],16)
        if value in (0x1861a2,0x1861b2):
            assert value&3==2 and value&1==0
            address=int(hit['carrier'],16)
            misaligned.append(dict(carrier=hit['carrier'],value=hit['word'],
                                   a32_aligned=False,thumb_entry_bit=False,
                                   context=im.span(address-16,32)))
    assert len(misaligned)==4

    result=dict(scope='Aligned saved words of rodata/data only; residual numeric matches from prior GUI-interior pointer census.',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                auditor_sha256=sha(Path(__file__).read_bytes()),
                counts=counts,reference_sequence=[f'0x{x:08x}' for x in reference],
                numeric_sequence_hits=numeric,misaligned_value_hits=misaligned,
                limitations=[
                    'Repeated monotonic numeric context strongly disfavors a callable pointer interpretation but does not identify the LUT owner or semantic units.',
                    'Even values ending in binary 10 are invalid conventional A32 branch targets and lack the Thumb entry bit; exotic address transformation is not excluded.',
                    'The scan covers aligned carriers in saved rodata/data, not computed runtime pointers, unaligned carriers, text pools or code outside the canonical sections.',
                ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('0x253cd: six ascending and three descending copies of one 25-word numeric sequence')


if __name__=='__main__':main()
