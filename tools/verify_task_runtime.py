#!/usr/bin/env python3
"""Execute own ARM/Thumb C task programs, scheduler APIs and stack retirement.

No factory bytes are loaded. Platform/IRQ delivery is synthetic; no camera or
peripheral hardware is used. C task bodies, heap and runtime execute fully.
"""
from pathlib import Path
import argparse,hashlib,json,struct
import unicorn
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ,UC_PROT_WRITE
from unicorn import arm_const as A
from arm_elf import load
BASE=Path(__file__).resolve().parents[1]
BOOT=0xc16c0000;BOOT_TOP=BOOT+8192;HEAP=0xc1600000;HEAP_END=HEAP+0x80000

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read32(u,p):return struct.unpack('<I',u.mem_read(p,4))[0]
def write32(u,p,v):u.mem_write(p,struct.pack('<I',v))
def checked(directory):
    report=json.loads((directory/'build.json').read_text())
    for item in report['sources']:
        if sha(BASE/item['path'])!=item['sha256']:raise ValueError('stale source: '+item['path'])
    for item in report['files']:
        if sha(directory/item['name'])!=item['sha256']:raise ValueError('stale file: '+item['name'])
    return report

def execute(directory,cpu,irq_enabled):
    build=checked(directory);checked(directory/'core');s=build['symbols']
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model({'946':A.UC_CPU_ARM_946,'926':A.UC_CPU_ARM_926}[cpu])
    load(u,(directory/'task-fixture.elf').read_bytes())
    u.mem_map(0xc1400000,0x420000,UC_PROT_READ|UC_PROT_WRITE)
    for p in [BOOT,0xc16e0000,0xc16f0000,HEAP_END]:u.mem_write(p,bytes([0xa7])*256)
    u.mem_map(0x22800000,0x1000,UC_PROT_READ|UC_PROT_WRITE);mmio=[]
    def rd(machine,access,address,size,value,data):
        write32(machine,address,4);mmio.append({'operation':'read','address':address,'bytes':size,'value':4})
    def wr(machine,access,address,size,value,data):mmio.append({'operation':'write','address':address,'bytes':size,'value':value})
    u.hook_add(UC_HOOK_MEM_READ,rd,begin=0x22800000,end=0x22800000)
    u.hook_add(UC_HOOK_MEM_WRITE,wr,begin=0x22800004,end=0x22800010)
    u.reg_write(A.UC_ARM_REG_CPSR,0xd2);u.reg_write(A.UC_ARM_REG_SP,0xc17a0000)
    u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_SP,0xc17f0000)
    write32(u,s['test_irq_enabled'],int(irq_enabled))
    layout=list(struct.unpack('<10I',u.mem_read(s['test_layout'],40)))
    stride,base_off,bytes_off,state_off,owned_off,id_off,generation_off,*_=layout
    def tasks():
        result=[]
        for n in range(6):
            p=s['test_tasks']+n*stride
            result.append({'pointer':p,'id':read32(u,p+id_off),'stack_base':read32(u,p+base_off),
                           'stack_bytes':read32(u,p+bytes_off),'state':u.mem_read(p+state_off,1)[0],
                           'owned':u.mem_read(p+owned_off,1)[0],'generation':read32(u,p+generation_off)})
        return result
    frees=[];retirements=[];trampolines=[];dispatches=[];windows=[];done=[];inside_irq=False;normal_dispatch_in_irq=[]
    def free(machine,address,size,data):
        pointer=machine.reg_read(A.UC_ARM_REG_R1);sp=machine.reg_read(A.UC_ARM_REG_SP)
        owners=[t for t in tasks() if t['stack_base']==pointer]
        assert len(owners)==1 and owners[0]['owned']==1
        task=owners[0];assert not (pointer<=sp<pointer+task['stack_bytes'])
        assert machine.reg_read(A.UC_ARM_REG_CPSR)&0xc0==0xc0
        if task['state']==128:assert BOOT<=sp<BOOT_TOP
        frees.append({'task_id':task['id'],'pointer':pointer,'SP':sp,'retiring':task['state']==128})
    u.hook_add(UC_HOOK_CODE,free,begin=s['m1_heap_free'],end=s['m1_heap_free'])
    def finish(machine,address,size,data):
        sp=machine.reg_read(A.UC_ARM_REG_SP);pointer=machine.reg_read(A.UC_ARM_REG_R0)
        task=next(t for t in tasks() if t['pointer']==pointer)
        assert BOOT<=sp<=BOOT_TOP and task['state']==128
        assert machine.reg_read(A.UC_ARM_REG_CPSR)&0xff==0xd3
        assert read32(machine,s['m1_dispatch_current'])==pointer and read32(machine,s['m1_dispatch_disabled'])==1
        retirements.append({'task_id':task['id'],'delete':machine.reg_read(A.UC_ARM_REG_R1),'SP':sp})
    u.hook_add(UC_HOOK_CODE,finish,begin=s['m1_task_finish_retirement'],end=s['m1_task_finish_retirement'])
    def trampoline(machine,address,size,data):trampolines.append(read32(machine,s['m1_dispatch_current']))
    u.hook_add(UC_HOOK_CODE,trampoline,begin=s['m1_task_return_trampoline'],end=s['m1_task_return_trampoline'])
    def dispatch(machine,address,size,data):
        if inside_irq:normal_dispatch_in_irq.append(address)
        dispatches.append({'kind':'direct','current':read32(machine,s['m1_dispatch_current']),'next':read32(machine,s['m1_dispatch_next'])})
    u.hook_add(UC_HOOK_CODE,dispatch,begin=s['m1_dispatch'],end=s['m1_dispatch'])
    # Lifetime monitor: after a successful free, payload access is forbidden
    # outside allocator operations until a later allocation reuses that range.
    # Allocator metadata/coalescing accesses are explicitly allowed and scoped
    # by actual entry/return PCs; no function or memory effect is skipped.
    heap_calls=[];return_sites=set();freed=[];lifetime_events=[];violations=[]
    def subtract(begin,end):
        pieces=[]
        for lo,hi in freed:
            if end<=lo or begin>=hi:pieces.append((lo,hi));continue
            if lo<begin:pieces.append((lo,begin))
            if end<hi:pieces.append((end,hi))
        freed[:]=pieces
    def heap_return(machine,address,size,data):
        while heap_calls and heap_calls[-1]['return']==address:
            call=heap_calls.pop();result=machine.reg_read(A.UC_ARM_REG_R0)
            if call['name']=='m1_heap_alloc' and result:
                subtract(result,result+call['argument'])
                lifetime_events.append({'operation':'allocate','pointer':result,'bytes':call['argument']})
            if call['name']=='m1_heap_free' and result==0:
                freed.append((call['argument'],call['argument']+call['bytes']))
                lifetime_events.append({'operation':'free','pointer':call['argument'],'bytes':call['bytes']})
    def heap_entry(name):
        def enter(machine,address,size,data):
            ret=machine.reg_read(A.UC_ARM_REG_LR)&~1;argument=machine.reg_read(A.UC_ARM_REG_R1)
            amount=0
            if name=='m1_heap_free':amount=next(t['stack_bytes'] for t in tasks() if t['stack_base']==argument)
            heap_calls.append({'name':name,'return':ret,'argument':argument,'bytes':amount})
            if ret not in return_sites:
                return_sites.add(ret);machine.hook_add(UC_HOOK_CODE,heap_return,begin=ret,end=ret)
        return enter
    for name in ['m1_heap_init','m1_heap_alloc','m1_heap_free','m1_heap_validate','m1_heap_get_stats','m1_heap_allocation_size']:
        u.hook_add(UC_HOOK_CODE,heap_entry(name),begin=s[name],end=s[name])
    def lifetime_access(machine,access,address,size,value,data):
        if heap_calls:return
        for lo,hi in freed:
            if address<hi and lo<address+size:
                violation={'pc':machine.reg_read(A.UC_ARM_REG_PC),'address':address,'bytes':size,'access':access}
                violations.append(violation);raise AssertionError('access to freed task payload: '+str(violation))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lifetime_access,begin=HEAP,end=HEAP_END-1)
    def stop(machine,address,size,data):done.append(address);machine.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop,begin=s['test_task_done'],end=s['test_task_done'])
    if irq_enabled:
        window=s['test_task_irq_window']
        def irq_window(machine,address,size,data):
            if not windows:windows.append(address);machine.emu_stop()
        u.hook_add(UC_HOOK_CODE,irq_window,begin=window,end=window)
    u.emu_start(s['test_task_boot'],0xffffffff,count=5_000_000)
    if irq_enabled:
        assert u.reg_read(A.UC_ARM_REG_PC)==window and not done
        old=u.reg_read(A.UC_ARM_REG_CPSR);assert old&0xff==0x13
        u.reg_write(A.UC_ARM_REG_CPSR,(old&~0x3f)|0x92);u.reg_write(A.UC_ARM_REG_SPSR,old)
        u.reg_write(A.UC_ARM_REG_LR,window+4);inside_irq=True
        # The callback itself must not invoke normal dispatch. Clear the marker
        # after wrapper depth becomes0, before return gate legitimately switches.
        def depth_zero(machine,access,address,size,value,data):
            nonlocal inside_irq
            if value==0:inside_irq=False
        u.hook_add(UC_HOOK_MEM_WRITE,depth_zero,begin=s['m1_irq_depth'],end=s['m1_irq_depth'])
        u.emu_start(s['m1_irq_entry'],0xffffffff,count=5_000_000)
    assert done and read32(u,s['test_failure'])==0,{'failure':read32(u,s['test_failure']),'pc':u.reg_read(A.UC_ARM_REG_PC)}
    assert not heap_calls, {'unfinished_allocator_scopes':heap_calls}
    count=read32(u,s['test_log_count']);events=list(struct.unpack('<'+'I'*count,u.mem_read(s['test_log'],4*count)))
    expected=[10,20,11]+([25] if irq_enabled else [])+[30,12,13,14,21,40,41,50]
    assert events==expected
    assert [x['task_id'] for x in retirements]==[5,1,2,3]
    assert [x['delete'] for x in retirements]==[0,1,0,1]
    assert [x['task_id'] for x in frees]==[5,1,2]
    assert len(trampolines)==2 and not normal_dispatch_in_irq
    final=tasks()
    assert all(t['state']==(1 if t['id']==4 else 0) for t in final)
    assert mmio==([{'operation':'read','address':0x22800000,'bytes':4,'value':4},
                   {'operation':'write','address':0x22800004,'bytes':4,'value':0xffffffef}] if irq_enabled else [])
    for p in [BOOT,0xc16e0000,0xc16f0000,HEAP_END]:assert bytes(u.mem_read(p,256))==bytes([0xa7])*256
    assert read32(u,s['m1_task_fault_code'])==0
    return {'irq_started_high_priority_task':irq_enabled,'events':events,'task_states':final,
            'owned_stack_releases':frees,'bootstrap_retirements':retirements,'normal_C_returns_via_trampoline':len(trampolines),
            'normal_dispatch_in_IRQ':normal_dispatch_in_irq,'MMIO':mmio,'guards_preserved':True,
            'heap_lifetime_events':lifetime_events,'freed_payload_access_violations':violations,
            'allocator_scopes_balanced_at_completion':True,
            'freed_payload_monitor':'allocator entry/return scopes permitted; outside accesses rejected until reallocation'}

def verify(directory,cpu):
    build=checked(directory);core=checked(directory/'core')
    return {'status':'all_own_C_task_runtime_checks_passed','cpu_model':cpu,'unicorn_version':unicorn.__version__,
            'hardware_validation':False,'factory_bytes_loaded':False,'scope':'own_executable_ARM_Thumb_C_tasks_runtime_heap_and_synthetic_IRQ',
            'verifier_sha256':sha(Path(__file__)),'ELF_loader_sha256':sha(BASE/'tools/arm_elf.py'),
            'task_fixture_sha256':sha(directory/'task-fixture.elf'),'core_build_sha256':sha(directory/'core/build.json'),
            'cases':[execute(directory,cpu,False),execute(directory,cpu,True)]}
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--cpu-model',choices=['946','926'],default='946');args=parser.parse_args()
    report=verify(args.build.resolve(),args.cpu_model)
    with args.output.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({'status':report['status'],'cases':len(report['cases']),'cpu_model':args.cpu_model}))
