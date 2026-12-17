#!/usr/bin/env python3
"""Bind two original byte-sum loops to factory envelopes; no updater execution."""
import collections
import json
from pathlib import Path
import struct
from m1fw.container import parse_container
from trusted_image import Image, OPEN, ROOT, sha


def main():
    im=Image(); out=OPEN/'evidence/directive-p1'
    source=ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
    raw=source.read_bytes()
    loops={
      0x10fa00:'01b05be20130d0240aa08320fbffff2a04009de500005ae15900001a',
      0x10fb38:'012052e20130d02403108120fbffff2a6b0200eb0800000a0b0000ea',
    }
    checks=[]
    for start,expected in loops.items():
        b=bytes.fromhex(expected); assert im.read(start,len(b))==b
        checks.append(dict(**im.span(start,len(b)),instructions=im.disasm(start,start+len(b))))
    table=[]
    for i in range(10):
        a=0x54c1ec+8*i;p=im.u32(a)
        table.append(dict(**im.span(a,8),name_pointer=f'0x{p:08x}',name=im.string(p),route_type=im.u32(a+4)))
    frames=[]
    for section in parse_container(raw):
        counts=collections.Counter(section.body)
        independently=sum(value*count for value,count in counts.items()) & 0xffffffff
        assert independently==section.declared_sum==section.calculated_sum
        # No modified image is created. Test only the observed arithmetic predicate.
        byte=section.body[0];delta=1 if byte<255 else -1
        changed=(independently+delta)&0xffffffff
        assert changed!=section.declared_sum
        frames.append(dict(section=section.section_id or 'main',header_offset=f'0x{section.header_offset:08x}',
            body_offset=f'0x{section.body_offset:08x}',length=section.declared_length,
            body_sha256=sha(section.body),header=section.raw_header,
            declared_sum=section.declared_sum,histogram_sum=independently,
            changed_first_byte_delta=delta,changed_sum=changed,
            stale_sum_rejected_by_arithmetic=True,
            matching_changed_sum_passes_arithmetic_only=True))
    result=dict(status='two_original_checksum_loops_statically_identified',hardware_validation=False,
        executed_original_instructions=False,full_acceptance_path_proved=False,signature_absence_proved=False,
        source_sha256=sha(raw),trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        checker_sha256=sha(Path(__file__).read_bytes()),loops=checks,envelopes=frames,section_names=table,
        reference_fields=[im.span(0x54c26d,7),im.span(0x54c275,4),im.span(0x54c279,5),
                          im.span(0x10fbd4,16),im.span(0x3b5704,12),im.span(0x1104fc,12)],
        unknowns=['updater mode/state reachability and file/storage/platform prerequisites',
                  'alternate pre-gate 0x00317030, mutable state and device/header compatibility',
                  'conditional transform 0x0010f250 on non-ASCII/alternate inputs; no cryptographic semantics assumed',
                  'all subsequent program/erase/verify callbacks and boot-chain enforcement',
                  'BootROM code/public-key policy unavailable; sum predicate cannot establish their absence'])
    with (out/'sum-checks.json').open('x') as f:json.dump(result,f,indent=2)
    print(json.dumps(dict(status=result['status'],envelopes=[{k:r[k] for k in ('section','length','declared_sum')} for r in frames],
                         executed_original_instructions=False,signature_absence_proved=False)))


if __name__=='__main__':main()
