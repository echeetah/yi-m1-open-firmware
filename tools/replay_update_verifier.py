#!/usr/bin/env python3
"""Run unmodified factory updater code on supplied RAM input, never on hardware.

No firmware helper is stubbed. Unmapped memory/MMIO stops the experiment.
Header/body mutations are volatile emulator inputs, not output firmware files.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import time
import unicorn
from unicorn import arm_const as A
from m1fw.container import parse_container
from system_headroom import Monitor
from trusted_image import Image,ROOT,OPEN,sha

INPUT=0x4554500c;RESULT=0xc17d0000;DESC=0xc17d1000;STACK=0xc17f0000;RETURN=0x1000
WATCH=[0x10f940,0x317030,0x37036c,0x40012c,0x190ca0,0x10fa10,0x10fa18,
       0x10fb48,0x10fb4c,0x10fb80,0x10fb84,0x8f18c,0x10f838,0x10f6a8,
       0x10f630,0x10fe50,0x10fbe4,0x110100,0x3122b4,0x31376c,
       0x23346c,0x2352d4,0x235bc0,0x234b48,0x2334b4,0x198eec,0x2334d4]


def changed(raw,scenario):
    b=bytearray(raw);sections=parse_container(raw)
    if scenario=='factory':return bytes(b),[]
    section=sections[1] if scenario.startswith('nd1') else sections[0]
    offset=section.body_offset
    edits=[]
    if scenario=='same-sum-main':
        assert b[offset]!=b[offset+1]
        b[offset],b[offset+1]=b[offset+1],b[offset]
        edits.append(dict(offset=hex(offset),before=raw[offset:offset+2].hex(),after=b[offset:offset+2].hex(),reason='permutation preserves byte sum'))
    else:
        b[offset]^=1
        edits.append(dict(offset=hex(offset),before=raw[offset:offset+1].hex(),after=b[offset:offset+1].hex(),reason='single-bit body change'))
        if scenario.endswith('fixed'):
            old=str(section.declared_sum).encode();new=str(sum(b[offset:section.end_offset])&0xffffffff).encode()
            assert len(new)==len(old)
            header=raw[section.header_offset:section.body_offset];at=section.header_offset+header.index(b'SUM='+old)+4
            b[at:at+len(old)]=new
            edits.append(dict(offset=hex(at),before=old.decode(),after=new.decode(),reason='file SUM field adjusted; no key material'))
    return bytes(b),edits


def execute(im,raw,cpu,scenario,entry,monitor,stop_before=None):
    payload,edits=changed(raw,scenario)
    u=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM_946 if cpu=='946' else A.UC_CPU_ARM_926)
    u.mem_map(0x1000,0x9b0000-0x1000,unicorn.UC_PROT_READ|unicorn.UC_PROT_EXEC)
    u.mem_write(0x2000,im.blobs['text']);u.mem_write(0x43f800,im.blobs['rodata'])
    u.mem_map(0xc09b0000,0x54000,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE);u.mem_write(0xc09b0000,im.blobs['data'])
    u.mem_map(0xc1400000,0x400000,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE)
    pages=(len(payload)+12+4095)&~4095
    u.mem_map(0x45545000,pages,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE)
    u.mem_write(INPUT,payload)
    u.mem_write(DESC,struct.pack('<II',len(payload),INPUT))
    u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_SP,STACK);u.reg_write(A.UC_ARM_REG_LR,RETURN)
    u.reg_write(A.UC_ARM_REG_R0,RESULT if entry==0x10f940 else 1)
    u.reg_write(A.UC_ARM_REG_R1,DESC)
    events=[];counts={};invalid=[];stops=[]

    def registers():
        return {f'r{i}':f'0x{u.reg_read(getattr(A,f"UC_ARM_REG_R{i}")):08x}' for i in range(12)} | {
            'sp':f'0x{u.reg_read(A.UC_ARM_REG_SP):08x}','lr':f'0x{u.reg_read(A.UC_ARM_REG_LR):08x}',
            'cpsr':f'0x{u.reg_read(A.UC_ARM_REG_CPSR):08x}'}

    def observation(uc,address,size,user):
        counts[address]=counts.get(address,0)+1
        if len(events)<2000:
            sp=u.reg_read(A.UC_ARM_REG_SP)
            event=dict(pc=f'0x{address:08x}',registers=registers(),instruction=im.span(address,4))
            if 0xc1400000<=sp<=0xc17fff00:event['stack_32_hex']=bytes(u.mem_read(sp,32)).hex()
            events.append(event)
        # Stop at the first per-section storage/preflight callback in wrapper mode.
        stop_points=({stop_before} if stop_before is not None else {0x3122b4,0x10f6a8,0x10f630})
        if entry!=0x10f940 and address in stop_points:
            stops.append(dict(pc=hex(address),reason='before original device/storage-dependent callback; not executed'))
            u.emu_stop()

    for pc in WATCH:u.hook_add(unicorn.UC_HOOK_CODE,observation,begin=pc,end=pc)

    def unmapped(uc,access,address,size,value,user):
        invalid.append(dict(access=access,address=f'0x{address:08x}',size=size,value=value,
                            pc=f'0x{u.reg_read(A.UC_ARM_REG_PC):08x}',registers=registers()))
        return False

    u.hook_add(unicorn.UC_HOOK_MEM_INVALID,unmapped)
    start=time.monotonic();error=None;chunks=0;checkpoint=0
    try:
        pc=entry
        while pc!=RETURN and not stops:
            monitor.check()
            # Bound C-engine calls so Python signals and the monitor stay responsive.
            u.emu_start(pc,RETURN,timeout=100000,count=2_000_000)
            chunks+=1;pc=u.reg_read(A.UC_ARM_REG_PC)
            if time.monotonic()-checkpoint>2:
                (monitor.path.parent/'progress.json').write_text(json.dumps(dict(
                    status='in_progress_not_a_conclusion',pc=f'0x{pc:08x}',registers=registers(),
                    events_tail=events[-8:],chunks=chunks,elapsed_seconds=time.monotonic()-start)))
                checkpoint=time.monotonic()
            if time.monotonic()-start>90:raise RuntimeError('scenario wall limit 90s')
    except (unicorn.UcError,RuntimeError) as e:error=type(e).__name__+': '+str(e)
    result=dict(cpu=cpu,scenario=scenario,entry=f'0x{entry:08x}',input_sha256=sha(payload),edits=edits,
        hardware_validation=False,helpers_substituted=[],original_instruction_bytes_modified=False,
        assumptions=['selected direct API entry/caller frame and RAM-only file buffer supplied by harness',
                     'canonical initialized .data loaded; mapped platform/BSS/stack RAM initially zero',
                     'no MMIO/device/storage response modeled; accesses to unmapped memory stop'],
        terminal_pc=f'0x{u.reg_read(A.UC_ARM_REG_PC):08x}',returned=u.reg_read(A.UC_ARM_REG_PC)==RETURN,
        terminal_registers=registers(),r0=u.reg_read(A.UC_ARM_REG_R0),
        output_words=list(struct.unpack('<22I',u.mem_read(RESULT,88))),
        input_after_sha256=sha(bytes(u.mem_read(INPUT,len(payload)))),
        instruction_landmark_counts={f'0x{k:08x}':v for k,v in counts.items()},events=events,
        landmark_semantics='before-instruction observations; a timeout/resume may observe the same instruction twice',
        invalid_memory=invalid,stops=stops,error=error,chunks=chunks,elapsed_seconds=time.monotonic()-start)
    if result['returned']:assert u.reg_read(A.UC_ARM_REG_SP)==STACK,'unbalanced original return frame'
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--cpu',choices=['946','926'],default='946')
    p.add_argument('--case',choices=['factory','main-stale','main-fixed','nd1-stale','nd1-fixed','same-sum-main'],default='factory')
    p.add_argument('--entry',choices=['verifier','wrapper'],default='verifier')
    p.add_argument('--stop-before',type=lambda value:int(value,0),
                   help='wrapper only: stop before this original instruction; no callback is executed')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    monitor=Monitor(a.output);im=Image()
    raw=(ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin').read_bytes()
    assert sha(raw)=='360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2'
    if a.stop_before is not None and a.entry!='wrapper':p.error('--stop-before requires --entry wrapper')
    if a.stop_before is not None and a.stop_before not in WATCH:p.error('--stop-before must be a watched address')
    result=execute(im,raw,a.cpu,a.case,0x10f940 if a.entry=='verifier' else 0x10fe50,monitor,a.stop_before)
    result.update(tool_sha256=sha(Path(__file__).read_bytes()),unicorn_version=unicorn.__version__,
                  trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()))
    monitor.check(force=True)
    (a.output/'result.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('cpu','scenario','terminal_pc','returned','r0','error','stops','instruction_landmark_counts')}))
    return 0 if result['returned'] or result['stops'] else 2


if __name__=='__main__':raise SystemExit(main())
