#!/usr/bin/env python3
"""Compile and execute own ARM timer C, differentially replay factory timers.

No instruction hooks replace functions. Fixture callbacks are actual compiled
C; factory callbacks and all original helper instructions execute as declared
in verify_factory_timers.py. No device, MMIO or wall-clock time is involved.
"""
from pathlib import Path
import argparse,hashlib,json,struct,subprocess
import unicorn
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_PROT_READ,UC_PROT_WRITE
from unicorn import arm_const as A
from arm_elf import load,segments
from verify_factory_timers import Machine,FACTORY_SHA,MASK,NODE,CB

BASE=Path(__file__).resolve().parents[1]
FIXTURE=r'''/* SPDX-License-Identifier: MIT; test-only independently authored code. */
#include "m1_timer.h"
static m1_timer_queue queue;
static m1_timer_event events[8];
volatile uint32_t trace[64][5],trace_count,errors,rearms;
static void record(void *argument)
{
    uint32_t index=trace_count++;
    if(index>=64) { errors|=1; return; }
    trace[index][0]=(uint32_t)(uintptr_t)argument;
    trace[index][1]=(uint32_t)queue.now;
    trace[index][2]=(uint32_t)(queue.now>>32);
    trace[index][3]=(uint32_t)queue.count;
    trace[index][4]=queue.processing;
}
static void rearm(void *argument)
{
    record(argument);
    if(events[0].owner) errors|=2;
    ++rearms;
    if(m1_timer_after(&queue,&events[0],0,rearm,argument)) errors|=4;
}
void fixture_init(uint32_t low,uint32_t high)
{
    unsigned i;
    m1_timer_init(&queue,(uint64_t)low|((uint64_t)high<<32));
    for(i=0;i<8;++i) m1_timer_event_init(&events[i]);
    trace_count=0;errors=0;rearms=0;
}
int fixture_after(uint32_t index,int32_t delay,uint32_t argument,uint32_t repeat)
{
    if(index>=8) return -1;
    return m1_timer_after(&queue,&events[index],delay,repeat?rearm:record,(void*)(uintptr_t)argument);
}
int fixture_tick(void) { return m1_timer_tick(&queue); }
int fixture_cancel(uint32_t index) { return index<8?m1_timer_cancel(&events[index]):-1; }
int fixture_validate(void) { return m1_timer_validate(&queue); }
const uintptr_t fixture_layout[]={ (uintptr_t)&queue,(uintptr_t)&events[0],sizeof(m1_timer_event),
    offsetof(m1_timer_event,deadline),offsetof(m1_timer_event,argument),
    offsetof(m1_timer_event,owner),offsetof(m1_timer_queue,count),
    (uintptr_t)&trace[0][0],(uintptr_t)&trace_count,(uintptr_t)&errors,(uintptr_t)&rearms };
'''
LINKER='''ENTRY(fixture_init)
PHDRS { code PT_LOAD FLAGS(5); ram PT_LOAD FLAGS(6); }
SECTIONS { . = 0x10000000; .text : { *(.text*) } :code
.rodata : { *(.rodata*) } :code
. = ALIGN(0x1000); .data : { *(.data*) } :ram
.bss (NOLOAD) : { *(.bss*) *(COMMON) } :ram
/DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) } }
'''
def sha(blob):return hashlib.sha256(blob).hexdigest()
def build(output):
    output.mkdir(parents=True,exist_ok=False)
    source=output/'fixture.c';source.write_text(FIXTURE)
    script=output/'fixture.ld';script.write_text(LINKER);commands=[]
    def run(command):
        commands.append(command)
        return subprocess.check_output(command,text=True,stderr=subprocess.STDOUT)
    flags=['-march=armv5te','-marm','-mfloat-abi=soft','-ffreestanding','-fno-builtin',
           '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
           '-Wa,--noexecstack','-Os','-Wall','-Wextra','-Werror','-I',str(BASE/'firmware/include')]
    for input_source,name in [(BASE/'firmware/src/timer.c','timer'),(source,'fixture')]:
        run(['arm-none-eabi-gcc',*flags,'-c',str(input_source),'-o',str(output/(name+'.o'))])
    elf=output/'timer-fixture.elf'
    run(['arm-none-eabi-ld','--fatal-warnings','-T',str(script),str(output/'timer.o'),str(output/'fixture.o'),'-o',str(elf)])
    assert not run(['arm-none-eabi-nm','-u',str(elf)]).strip()
    symbols={}
    for line in run(['arm-none-eabi-nm','--defined-only',str(elf)]).splitlines():
        fields=line.split()
        if len(fields)==3:symbols[fields[2]]=int(fields[0],16)
    sources=[BASE/'firmware/src/timer.c',BASE/'firmware/include/m1_timer.h',Path(__file__).resolve(),
             BASE/'tools/verify_factory_timers.py',BASE/'tools/arm_elf.py',source,script]
    report={'commands':commands,'compiler':run(['arm-none-eabi-gcc','--version']).splitlines()[0],
            'symbols':symbols,'load_segments':segments(elf.read_bytes()),'undefined_symbols':[],
            'sources':[{'path':str(p.resolve()),'sha256':sha(p.read_bytes())} for p in sources],
            'files':[{'name':p.name,'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in sorted(output.iterdir()) if p.is_file()]}
    (output/'build.json').write_text(json.dumps(report,indent=2)+'\n')
    return report
class Own:
    def __init__(self,directory,cpu,now):
        self.build=json.loads((directory/'build.json').read_text())
        for item in self.build['sources']:assert sha(Path(item['path']).read_bytes())==item['sha256'],'stale source'
        self.uc=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        self.uc.ctl_set_cpu_model({'946':A.UC_CPU_ARM_946,'926':A.UC_CPU_ARM_926}[cpu])
        elf=(directory/'timer-fixture.elf').read_bytes()
        assert sha(elf)==next(x['sha256'] for x in self.build['files'] if x['name']=='timer-fixture.elf')
        load(self.uc,elf)
        self.uc.mem_map(0xc1700000,0x10000,UC_PROT_READ|UC_PROT_WRITE)
        self.uc.reg_write(A.UC_ARM_REG_CPSR,0xd3);self.uc.reg_write(A.UC_ARM_REG_SP,0xc170fff0)
        self.layout=struct.unpack('<11I',self.uc.mem_read(self.build['symbols']['fixture_layout'],44))
        self.call('fixture_init',[now&0xffffffff,now>>32])
    def r32(self,address):return struct.unpack('<I',self.uc.mem_read(address,4))[0]
    def r64(self,address):return struct.unpack('<Q',self.uc.mem_read(address,8))[0]
    def call(self,name,args=()):
        stop=0x10000ff0;sp=self.uc.reg_read(A.UC_ARM_REG_SP)
        for reg,value in zip([A.UC_ARM_REG_R0,A.UC_ARM_REG_R1,A.UC_ARM_REG_R2,A.UC_ARM_REG_R3],args):self.uc.reg_write(reg,value&0xffffffff)
        self.uc.reg_write(A.UC_ARM_REG_LR,stop)
        self.uc.emu_start(self.build['symbols'][name],stop,count=500_000)
        assert self.uc.reg_read(A.UC_ARM_REG_PC)==stop and self.uc.reg_read(A.UC_ARM_REG_SP)==sp
        value=self.uc.reg_read(A.UC_ARM_REG_R0)
        return value if value<0x80000000 else value-0x100000000
    def after(self,index,delay,arg,repeat=0):assert self.call('fixture_after',[index,delay,arg,repeat])==0
    def tick(self):assert self.call('fixture_tick')==0
    def result(self):
        q,events,stride,deadline_offset,argument_offset,owner_offset,count_offset,trace,count,errors,rearms=self.layout
        values=[]
        for index in range(8):
            event=events+index*stride
            if self.r32(event+owner_offset):values.append({'index':index,'deadline':self.r64(event+deadline_offset),'argument':self.r32(event+argument_offset)})
        callbacks=[]
        for index in range(self.r32(count)):
            arg,low,high,remaining,processing=struct.unpack('<5I',self.uc.mem_read(trace+index*20,20))
            callbacks.append({'argument':arg,'now':low|(high<<32),'remaining_count':remaining,'processing':processing})
        assert self.call('fixture_validate')==0 and self.r32(errors)==0
        assert self.r32(q+count_offset)==len(values)
        return {'now':self.r64(q),'active_events':values,'callbacks':callbacks,'errors':self.r32(errors),'rearms':self.r32(rearms)}
def compare(factory,own,rearm=False):
    f=factory.result();o=own.result();assert f['now']==o['now']
    assert [x['now'] for x in f['callbacks']]==[x['now'] for x in o['callbacks']]
    if not rearm:assert [x['argument'] for x in f['callbacks']]==[x['argument'] for x in o['callbacks']]
    assert sorted(x['deadline'] for x in f['queue'])==sorted(x['deadline'] for x in o['active_events'])
    assert all(x['processing']==1 for x in o['callbacks'])
    return {'factory':f,'own':o,'matching_tick_deadlines_callback_order':True}
def verify(directory,cpu):
    image=(BASE/'derived/factory-sequential/text.decompressed').read_bytes();assert sha(image)==FACTORY_SHA
    cases=[]
    for now in [0,100,0xffffffff,MASK]:
        for delay in [-1,0,1,10,2147483647]:
            f=Machine(image,cpu,now);o=Own(directory,cpu,now)
            f.after(NODE,delay,123);o.after(0,delay,123)
            assert (f.r64(NODE+8)==o.r64(o.layout[1]+o.layout[3])) if delay!=-1 else not f.queue()
            f.tick();o.tick()
            cases.append({'kind':'relative_deadline_expiry','initial_now':now,'delay':delay,**compare(f,o)})
    for now in [100,0xfffffffe,MASK-2,(1<<63)-2]:
        f=Machine(image,cpu,now);o=Own(directory,cpu,now)
        for index,delay in enumerate([3,0,1,0,2]):f.after(NODE+index*32,delay,index+1);o.after(index,delay,index+1)
        for step in range(4):f.tick();o.tick()
        cases.append({'kind':'FIFO_order_wrap','initial_now':now,**compare(f,o)})
    f=Machine(image,cpu,MASK-1);o=Own(directory,cpu,MASK-1)
    f.after(NODE,0,NODE,callback=CB+0x100);o.after(0,0,1,repeat=1)
    for step in range(5):f.tick();o.tick()
    assert o.result()['rearms']==5
    cases.append({'kind':'actual_C_callback_rearms_self','argument_normalization':'factory=node pointer; own=tag1',**compare(f,o,True)})
    f=Machine(image,cpu,10);o=Own(directory,cpu,10)
    tcb=NODE;event=tcb+0x4c
    f.w32(tcb,tcb);f.w32(tcb+4,tcb);f.w32(tcb+0x38,NODE+0x1000);f.uc.mem_write(tcb+0x23,b'\x06')
    f.after(event,0,31);f.after(NODE+0x100,1,32);o.after(0,0,31);o.after(1,1,32)
    f.call(0x3cf0,[tcb]);assert o.call('fixture_cancel',[0])==0
    for step in range(2):f.tick();o.tick()
    cases.append({'kind':'cancel_before_expiry','factory_cancel_scope':'actual wait-release embedded timer; own independent generic cancel',**compare(f,o)})
    return {'status':'all_own_factory_timer_differential_checks_passed','cpu_model':cpu,
            'unicorn_version':unicorn.__version__,'hardware_validation':False,
            'helpers_skipped':[],'own_callback_execution':'actual compiled ARM C writes trace/rearms event; no callback hooks',
            'factory_text_sha256':sha(image),'verifier_sha256':sha(Path(__file__).read_bytes()),
            'own_timer_source_sha256':sha((BASE/'firmware/src/timer.c').read_bytes()),
            'own_timer_header_sha256':sha((BASE/'firmware/include/m1_timer.h').read_bytes()),
            'build_manifest_sha256':sha((directory/'build.json').read_bytes()),'cases':cases}
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True);parser.add_argument('--create-build',action='store_true')
    parser.add_argument('--cpu-model',choices=['946','926'],default='946');parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.create_build:build(args.build.resolve())
    report=verify(args.build.resolve(),args.cpu_model)
    with args.output.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({'status':report['status'],'cases':len(report['cases']),'cpu_model':args.cpu_model}))
