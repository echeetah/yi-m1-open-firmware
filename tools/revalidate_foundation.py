#!/usr/bin/env python3
"""Re-read old audit premises against the canonical image, without applying patches."""
import ast
import argparse
import contextlib
import io
import json
import re
import runpy
import struct
import uuid
from pathlib import Path
from trusted_image import Image, OPEN, ROOT, BASES, sha

AUDIT = ROOT/'agent-tasks/audit-2026-10-16'
OUT = OPEN/'evidence/directive-p0'
RANGES = [
    (0xe9b4,0xeb88),(0xedc8,0xeef0),(0x1917d0,0x191960),(0x191a74,0x191a80),
    (0x155e0c,0x155e1c),(0x15560c,0x155614),(0xf880,0xf888),
    (0x371a88,0x371ac0),(0x38d958,0x38d9c0),(0x38d6bc,0x38d6e4),
    (0x3bfc58,0x3bfc5c),(0x3c3fa8,0x3c3fc8),(0x126180,0x12618c),(0x375734,0x375760),
    (0x34b80,0x34bf8),(0x386ac,0x38818),(0x1165e0,0x1165e8),
    (0x213bbc,0x213bd8),(0x213c54,0x213c64),(0x2152d8,0x215308),
    (0xbc830,0xbc918),(0x337b80,0x337d20),(0x2420,0x24c8),(0x27c0,0x2834),
    (0x163d78,0x163db0),(0x163f10,0x163f30),(0x150190,0x1505f0),
    (0x24e3c,0x24f98),(0xe718,0xe884),(0x198bbc,0x198c48),(0x195690,0x195740),
    (0x2eac,0x2f38),(0x86190,0x861b8),(0x874b0,0x875fc),(0x86c80,0x86d20),
    (0x18e764,0x18e7b0),(0xb1930,0xb1a78),(0x3fd764,0x3fd82c),
    (0x150a64,0x150b10),(0x19590,0x195d0),(0xc1938,0xc1a0c),
    (0x1dc18,0x1dd18),(0x163868,0x163944),(0x3eaf24,0x3eaf80),(0x2d84c,0x2d890),
    (0x2ea2f4,0x2ea340),(0xe6fbc,0xe7200),(0x155f88,0x1560b0),
    (0x152790,0x152810),(0x153278,0x1532e0),(0x399964,0x399ad4),(0x19c18,0x19c24),
]


def file_identity(p):
    import hashlib
    h = hashlib.sha256()
    with p.open('rb') as f:
        while b := f.read(1024*1024): h.update(b)
    return dict(path=str(p.relative_to(ROOT)), bytes=p.stat().st_size, sha256=h.hexdigest())


def dng_metadata(p):
    entries=[]; seen=set()
    with p.open('rb') as f:
        def read(o,n):
            if o<0 or n<0 or o+n>p.stat().st_size: raise ValueError('TIFF bounds')
            f.seek(o); b=f.read(n); assert len(b)==n; return b
        head=read(0,8); assert head[:4]==b'II*\0'
        def walk(off):
            if not off or off in seen:return
            seen.add(off); count=int.from_bytes(read(off,2),'little'); assert count<1000
            for j in range(count):
                at=off+2+j*12;raw=read(at,12);tag,typ,n,value=struct.unpack('<HHII',raw)
                size={1:1,2:1,3:2,4:4,5:8,7:1,9:4,10:8}.get(typ)
                if size is None:continue
                size*=n; pos=at+8 if size<=4 else value
                if tag in (256,257,258,259,279,50706,50707,50714,50717,33421,33422):
                    entries.append(dict(ifd=hex(off), entry_offset=hex(at), tag=hex(tag),
                                        type=typ,count=n,payload_offset=hex(pos), bytes=read(pos,min(size,64)).hex()))
                if tag in (330,34665,34853):
                    assert typ==4 and n<32
                    for k in range(n):walk(int.from_bytes(read(pos+4*k,4),'little'))
            walk(int.from_bytes(read(off+2+count*12,4),'little'))
        walk(int.from_bytes(head[4:8],'little'))
    return dict(identity=file_identity(p),tags=entries)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=OUT)
    args=parser.parse_args(); output=args.output
    output.mkdir(parents=True,exist_ok=True)
    im=Image()
    result=dict(scope='decoder-impact revalidation, not complete function/hardware verification',
                manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                script_sha256=sha(Path(__file__).read_bytes()), windows={}, data_spans={})
    legacy={n:(ROOT/'research/YI-M1-firmware-3.2-int/3.2-int'/f).read_bytes() for n,f in
            dict(text='firmware.bin.0.00008192.decompressed',rodata='firmware.bin.0.03127296.decompressed',data='firmware.bin.0.07251968.decompressed').items()}
    for a,z in RANGES:
        n,off=im.location(a,z-a); new=im.read(a,z-a);old=legacy[n][off:off+z-a]
        result['windows'][f'0x{a:08x}']=dict(start=f'0x{a:08x}',end_exclusive=f'0x{z:08x}',
            legacy_hex=old.hex(),trusted_hex=new.hex(),different_bytes=sum(x!=y for x,y in zip(old,new)),
            instructions=im.disasm(a,z))
    for a,n in [(0x5313cc,96),(0x8715d0,12),(0xc09c3828,12*28),(0xc09c2ef0,80),
                (0x85d8ac,18),(0x85d94c,38),(0x53117f,96),(0x52f942,128),(0x43f479,928)]:
        try: im.location(a,n)
        except ValueError:
            result['data_spans'][f'0x{a:08x}']=dict(vma=f'0x{a:08x}',length=n,
                status='not_contained_in_any_initialized_section',
                explanation='A gap is not evidence of initialized zero bytes or safe executable storage.')
            continue
        name,off=im.location(a,n);old=legacy[name][off:off+n]
        row=im.span(a,n);row.update(legacy_hex=old.hex(),different_bytes=sum(x!=y for x,y in zip(old,im.read(a,n))))
        result['data_spans'][f'0x{a:08x}']=row
    result['iso']=[dict(vma=f'0x{0x5313cc+i*8:08x}',value=im.u32(0x5313cc+i*8),
                        name=im.string(im.u32(0x5313cc+i*8+4))) for i in range(12)]
    result['gatt']=[dict(**im.span(0xc09c3828+i*28,28),
                         uuid=str(uuid.UUID(bytes=im.read(0xc09c3828+i*28,16)[::-1])),
                         words=list(struct.unpack('<III',im.read(0xc09c3828+i*28+16,12)))) for i in range(12)]
    result['http']=[dict(**im.span(0x6b86ac+i*8,8), name=im.string(im.u32(0x6b86ac+i*8)),
                         handler=f'0x{im.u32(0x6b86ac+i*8+4):08x}') for i in range(45)]
    # This selected entry is id, count, then inline string pointers.
    result['video_dictionary_header']=im.span(0xc09c2ef0,28)
    count=im.u32(0xc09c2ef4);assert count==13
    result['video_dictionary']=dict(id=im.u32(0xc09c2ef0),count=count,values=[
        dict(index=i,pointer=f'0x{im.u32(0xc09c2ef8+i*4):08x}',
             name=im.string(im.u32(0xc09c2ef8+i*4))) for i in range(count)])
    result['search']={}
    for pattern in (b'Resolution\0',b'RAW+JPG\0',b'RAWJ-S\0',b'RAWJ-M\0',b'RAWJ-L\0',
                    b'Fluorescent\0',b'Sunny\0',b'ChangeCurrentFrame\0',b'CARD,ALL\0',b'WIFIDUMP.SDK\0'):
        hits=[]
        for n,b in im.blobs.items():
            pos=0
            while (pos:=b.find(pattern,pos))>=0:
                hits.append(im.span(BASES[n]+pos,len(pattern)));pos+=1
        result['search'][pattern.decode('ascii').rstrip('\0')]=hits
    assert result['search']['Resolution'] and result['search']['RAWJ-S']
    result['branch_candidates']=im.branch_candidates([0x1165e0,0x38788,0x2152d8,0x3fd764,0x3fd778,0x155e0c,0x1dc18])
    assert len(result['branch_candidates']['0x00038788'])>=1 # positive control for branch scanner
    patch_tree=ast.parse((ROOT/'agent-tasks/firmware_patcher.py').read_text())
    # Evaluate only the literal PATCHES expression: no patcher execution or image write.
    expr=next(n.value for n in patch_tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='PATCHES' for t in n.targets))
    patches=eval(compile(ast.Expression(expr),'<literal patch table>','eval'),{'__builtins__':{},'bytes':bytes})
    result['patch_originals']=[dict(vma=f'0x{a:08x}',expected=old.hex(),actual=im.read(a,len(old)).hex(),
                                   match=im.read(a,len(old))==old,name=name) for a,old,new,name,desc in patches]
    assert all(p['match'] for p in result['patch_originals'])
    result['esteg_headers']=[]
    for p in sorted((ROOT/'agent-tasks/payloads').glob('ESTEG_*.DBG')):
        raw=p.read_bytes();head,body=raw.split(b'$data=',1)
        size=head.split(b'$datasize=',1)[1].splitlines()[0]
        parsed=re.match(rb'[ \t]*[+]?([0-9]+)',size)
        result['esteg_headers'].append(dict(identity=file_identity(p),size_text=size.decode(),
                                             decimal_prefix=int(parsed[1]) if parsed else 0,body_size=len(body)))
    assert im.read(0x191a74,4).hex()=='0a20a0e3'
    assert im.read(0x15560c,4).hex()=='05008ce8'
    assert im.read(0x861ac,4).hex()=='600000ca'
    assert im.u32(0x5313f4)==5 and im.read(0x8715d0+3,1)==b'\0'
    assert im.u32(0xc09c3860+16)==16
    result['media']=[dng_metadata(ROOT/'research'/n) for n in ('P7070474.DNG','P7060630.DNG')]
    media=ROOT/'yi-m1-remote-control/fable research/wifi-experiment-results/run_20260724_123309_clips_lens'
    result['mp4'] = []
    for p in sorted(media.glob('P724000[34].MP4')):
        raw=p.read_bytes();pos=raw.find(b'avcC');assert pos>=4
        length=int.from_bytes(raw[pos-4:pos],'big');assert 11<=length<=1024 and pos-4+length<=len(raw)
        result['mp4'].append(dict(identity=file_identity(p),avcC_offset=hex(pos),
                                  configuration_version=raw[pos+4],AVCProfileIndication=raw[pos+5],
                                  profile_compatibility=raw[pos+6],AVCLevelIndication=raw[pos+7],
                                  avcC_bytes=raw[pos+4:pos-4+length].hex()))
    # Existing offline regression is reused with all network calls mocked; outputs go here.
    captured=io.StringIO()
    with contextlib.redirect_stdout(captured):runpy.run_path(str(AUDIT/'root_client_checks.py'),run_name='__main__')
    result['published_sdk_offline_regression']=json.loads(captured.getvalue())
    result['source_identities']=[file_identity(p) for p in [AUDIT/'AUDIT_REPORT_RU.md',
        ROOT/'agent-tasks/AUDIT_2026-10-15.md', ROOT/'agent-tasks/firmware_patcher.py',
        AUDIT/'root_client_checks.py', ROOT/'agent-tasks/work/track12_http_liveview_api.md']]
    result['accepted_checks']=dict(datasize_is_base10=True,formatter_writes_through_stack_argument=True,
        patch_861ac_expected_60=True,iso400_high_flag_removed=True,sensor_34_removed=True,
        gatt_a3_words_corrected=True,all_nine_patch_originals_match=True,
        branch_positive_control=True,literal_search_positive_control=True)
    with (output/'revalidation.json').open('x') as f:json.dump(result,f,indent=2,ensure_ascii=False)
    lines=[]
    for name,win in result['windows'].items():
        lines.append('\nRANGE '+name+'..'+win['end_exclusive']+' changed_bytes='+str(win['different_bytes']))
        for r in win['instructions']:
            tail=' ; literal '+json.dumps(r['literal'],ensure_ascii=False) if 'literal'in r else ''
            lines.append(f"{r['vma']} off={r['decoded_file_offset']} {r['bytes_hex']} {r['mnemonic']} {r['operands']}{tail}")
    with (output/'disassembly.txt').open('x') as f:f.write('\n'.join(lines)+'\n')
    print(json.dumps(dict(windows=len(result['windows']),changed_windows=[n for n,w in result['windows'].items() if w['different_bytes']],
                          patch_originals=len(result['patch_originals']),gatt=len(result['gatt']),http=len(result['http']),
                          checks=result['accepted_checks']),ensure_ascii=False))


if __name__=='__main__':main()
