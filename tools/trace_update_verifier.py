#!/usr/bin/env python3
"""Focused raw ARM windows and positive-controlled candidate scans, no execution."""
import argparse
import json
from pathlib import Path
import struct
from trusted_image import Image, OPEN, BASES, sha

DEFAULT=[(0x1273c0,0x127490),(0x43c80,0x43d20),(0x1266b0,0x126720),
         (0x126780,0x126820),(0x471f0,0x47500)]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--range',action='append',dest='ranges',help='hex start:end, both ARM aligned')
    p.add_argument('--target',action='append',type=lambda x:int(x,0),default=[])
    a=p.parse_args(); im=Image()
    spans=[tuple(int(x,16) for x in s.split(':')) for s in a.ranges] if a.ranges else DEFAULT
    assert all(x%4==0 and y%4==0 and 0<y-x<=8192 for x,y in spans)
    if a.output.exists():raise FileExistsError(a.output)
    a.output.mkdir(parents=True)
    rows={f'0x{x:08x}':im.disasm(x,y) for x,y in spans}
    result=dict(scope='raw ARM static decoding including possible literal pools; no complete call graph',
                trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                tool_sha256=sha(Path(__file__).read_bytes()),windows=rows,
                branch_candidates=im.branch_candidates([0x127428,*a.target]),strings={})
    for pattern in (b'FIRMWARE.BIN',b'BAD FIRMWARE',b'LENGTH=',b'SUM=',b'BAD FONTDATA',b'PARTITION ERR'):
        found=[]
        for name,b in im.blobs.items():
            at=0
            while (at:=b.find(pattern,at))>=0:
                found.append(im.span(BASES[name]+at,len(pattern)));at+=1
        result['strings'][pattern.decode()]=found
    assert result['strings']['FIRMWARE.BIN'] and result['branch_candidates']['0x00127428']
    (a.output/'trace.json').write_text(json.dumps(result,indent=2)+'\n')
    lines=[]
    for name,rs in rows.items():
        lines.append('\nRANGE '+name)
        for r in rs:
            lit=r.get('literal',{}); suffix=''
            if lit:suffix=' ; '+lit['vma']+'='+lit['u32']+' '+repr(lit.get('pointed_string',''))
            lines.append(f"{r['vma']} off={r['decoded_file_offset']} {r['bytes_hex']} {r['mnemonic']:8s} {r['operands']}{suffix}")
    (a.output/'disassembly.txt').write_text('\n'.join(lines)+'\n')
    print(json.dumps(dict(windows=len(rows),branch_counts={k:len(v) for k,v in result['branch_candidates'].items()},
                         strings={k:len(v) for k,v in result['strings'].items()})))


if __name__=='__main__':main()
