#!/usr/bin/env python3
"""Actual own ARM/Thumb C IPC waits/resumes and synthetic timer IRQ delivery."""
from pathlib import Path
import argparse,json,struct
import unicorn
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_WRITE
from unicorn import arm_const as A
from verify_task_runtime import checked,sha,read32,write32
from arm_elf import load
BASE=Path(__file__).resolve().parents[1]
def execute(directory,cpu):
    b=checked(directory);checked(directory/'core');s=b['symbols']
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model({'946':A.UC_CPU_ARM_946,'926':A.UC_CPU_ARM_926}[cpu])
    load(u,(directory/'ipc-fixture.elf').read_bytes())
    u.mem_map(0xc1400000,0x420000,UC_PROT_READ|UC_PROT_WRITE)
    guards=[0xc16c0000,0xc16e0000,0xc1680000]
    for p in guards:u.mem_write(p,bytes([0xa7])*256)
    u.mem_map(0x22800000,4096,UC_PROT_READ|UC_PROT_WRITE);mmio=[]
    def rd(m,access,address,size,value,data):
        write32(m,address,4);mmio.append({'read':address,'bytes':size,'value':4})
    def wr(m,access,address,size,value,data):mmio.append({'write':address,'bytes':size,'value':value})
    u.hook_add(UC_HOOK_MEM_READ,rd,begin=0x22800000,end=0x22800000)
    u.hook_add(UC_HOOK_MEM_WRITE,wr,begin=0x22800004,end=0x22800010)
    u.reg_write(A.UC_ARM_REG_CPSR,0xd2);u.reg_write(A.UC_ARM_REG_SP,0xc17a0000)
    u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_SP,0xc17f0000)
    stride,baseoff,bytesoff,stateoff,ownoff,idoff,slotstride,activeoff=struct.unpack('<8I',u.mem_read(s['ipc_layout'],32))
    def tasks():
        return [{'pointer':s['ipc_tasks']+n*stride,'id':read32(u,s['ipc_tasks']+n*stride+idoff),
                 'state':u.mem_read(s['ipc_tasks']+n*stride+stateoff,1)[0],
                 'stack':read32(u,s['ipc_tasks']+n*stride+baseoff),'bytes':read32(u,s['ipc_tasks']+n*stride+bytesoff),
                 'wait_active':read32(u,s['ipc_slots']+n*slotstride+activeoff)} for n in range(6)]
    done=[];armed=True;windows=[];api_entries=[];returns=[];pending=[];sites=set();blocks=[];wakes=[];dispatches=[];frees=[]
    def stop(m,pc,size,data):done.append(pc);m.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop,begin=s['ipc_done'],end=s['ipc_done'])
    def window(m,pc,size,data):
        nonlocal armed
        if armed:armed=False;windows.append(pc);m.emu_stop()
        else:armed=True
    u.hook_add(UC_HOOK_CODE,window,begin=s['ipc_irq_window'],end=s['ipc_irq_window'])
    def returned(m,pc,size,data):
        current=read32(m,s['m1_dispatch_current'])
        for call in list(pending):
            if call['return_pc']==pc and call['current']==current:
                result=m.reg_read(A.UC_ARM_REG_R0);result=result-(1<<32) if result>>31 else result
                returns.append({**call,'result':result,'return_SP':m.reg_read(A.UC_ARM_REG_SP)})
                assert m.reg_read(A.UC_ARM_REG_SP)==call['SP']
                pending.remove(call)
    def api(name):
        def hook(m,pc,size,data):
            call={'name':name,'current':read32(m,s['m1_dispatch_current']),'return_pc':m.reg_read(A.UC_ARM_REG_LR)&~1,
                  'SP':m.reg_read(A.UC_ARM_REG_SP),'depth':read32(m,s['m1_irq_depth'])}
            api_entries.append(call);pending.append(call)
            if call['return_pc'] not in sites:
                sites.add(call['return_pc']);m.hook_add(UC_HOOK_CODE,returned,begin=call['return_pc'],end=call['return_pc'])
        return hook
    for name in ['m1_sem_wait','m1_flag_wait','m1_mail_receive','m1_task_delay']:
        u.hook_add(UC_HOOK_CODE,api(name),begin=s[name],end=s[name])
    def state_hook(ledger):
        def hook(m,pc,size,data):
            t=m.reg_read(A.UC_ARM_REG_R1);task=next(x for x in tasks() if x['pointer']==t)
            ledger.append({'task_id':task['id'],'state_before':task['state'],'SP':m.reg_read(A.UC_ARM_REG_SP)})
        return hook
    u.hook_add(UC_HOOK_CODE,state_hook(blocks),begin=s['m1_task_core_wait'],end=s['m1_task_core_wait'])
    u.hook_add(UC_HOOK_CODE,state_hook(wakes),begin=s['m1_task_core_wake'],end=s['m1_task_core_wake'])
    def dispatch(m,pc,size,data):
        depth=read32(m,s['m1_irq_depth']);assert depth==0,'ordinary dispatch during IRQ callback'
        dispatches.append({'current':read32(m,s['m1_dispatch_current']),'next':read32(m,s['m1_dispatch_next'])})
    u.hook_add(UC_HOOK_CODE,dispatch,begin=s['m1_dispatch'],end=s['m1_dispatch'])
    def free(m,pc,size,data):
        pointer=m.reg_read(A.UC_ARM_REG_R1);sp=m.reg_read(A.UC_ARM_REG_SP)
        task=next(t for t in tasks() if t['stack']==pointer)
        assert not pointer<=sp<pointer+task['bytes']
        frees.append({'task_id':task['id'],'SP':sp,'pointer':pointer})
    u.hook_add(UC_HOOK_CODE,free,begin=s['m1_heap_free'],end=s['m1_heap_free'])
    HEAP=0xc1600000;HEAP_END=HEAP+0x80000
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
            if name=='m1_heap_free':amount=next(t['bytes'] for t in tasks() if t['stack']==argument)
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
    u.emu_start(s['ipc_boot'],0xffffffff,count=10_000_000)
    for tick in range(1,8):
        assert not done and u.reg_read(A.UC_ARM_REG_PC)==s['ipc_irq_window'],{'tick':tick,'failure':read32(u,s['ipc_failure']),'PC':u.reg_read(A.UC_ARM_REG_PC)}
        old=u.reg_read(A.UC_ARM_REG_CPSR);assert old&0xff==0x13
        u.reg_write(A.UC_ARM_REG_CPSR,(old&~0x3f)|0x92);u.reg_write(A.UC_ARM_REG_SPSR,old)
        u.reg_write(A.UC_ARM_REG_LR,s['ipc_irq_window']+4)
        u.emu_start(s['m1_irq_entry'],0xffffffff,count=10_000_000)
    assert done and read32(u,s['ipc_failure'])==0,{'failure':read32(u,s['ipc_failure']),'PC':u.reg_read(A.UC_ARM_REG_PC)}
    n=read32(u,s['ipc_event_count']);events=list(struct.unpack('<'+'I'*n,u.mem_read(s['ipc_events'],4*n)))
    expected=[10,20,30,11,21,12,13,22,14,23,31,15,60,16,32,17,18,33,24,34,25,35]
    assert events==expected,events
    # The victim's blocked call is intentionally abandoned by terminate/delete;
    # every other API call must return to its exact original task SP.
    assert len(pending)==1 and pending[0]['current']==s['ipc_tasks']+3*stride and pending[0]['name']=='m1_sem_wait',pending
    assert [x['task_id'] for x in blocks]==[1,2,1,1,1,2,4,1,2]
    assert [x['task_id'] for x in wakes]==[1,2,1,1,1,1,2,2]
    assert all(t['state']==(1 if t['id']==3 else 0) and not t['wait_active'] for t in tasks())
    assert [x['task_id'] for x in frees]==[4,1,2]
    assert not heap_calls,heap_calls
    assert mmio==[{'read':0x22800000,'bytes':4,'value':4},
                  {'write':0x22800004,'bytes':4,'value':0xffffffef}]*7
    assert len(windows)==7 and read32(u,s['m1_task_fault_code'])==0
    for p in guards:assert bytes(u.mem_read(p,256))==bytes([0xa7])*256
    return {'events':events,'actual_block_transitions':blocks,'actual_wake_transitions':wakes,'API_entries':api_entries,
            'API_returns':returns,'ordinary_dispatches':dispatches,'owned_stack_frees':frees,'final_tasks':tasks(),
            'terminated_wait_continuation_never_resumed':pending,
            'synthetic_IRQs':7,'MMIO':mmio,'periodic_callback_ticks':[read32(u,s['ipc_periodic_times']+4*i) for i in range(3)],
            'cancelled_timer_calls':read32(u,s['ipc_cancelled_count']),'guards_preserved':True,
            'heap_lifetime_events':lifetime_events,'freed_payload_access_violations':violations,
            'allocator_scopes_balanced_at_completion':True,
            'freed_payload_monitor':'allocator entry/return scopes permitted; outside accesses rejected until reallocation'}
def verify(directory,cpu):
    return {'status':'all_own_IPC_timer_C_execution_checks_passed','hardware_validation':False,'factory_bytes_loaded':False,
            'cpu_model':cpu,'unicorn_version':unicorn.__version__,'scope':'own_ARM_Thumb_C_block_resume_and_synthetic_timer_IRQ_not_camera_boot',
            'verifier_sha256':sha(Path(__file__)),'ELF_loader_sha256':sha(BASE/'tools/arm_elf.py'),
            'fixture_sha256':sha(directory/'ipc-fixture.elf'),'core_build_sha256':sha(directory/'core/build.json'),
            'case':execute(directory,cpu)}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--cpu-model',choices=['946','926'],default='946');a=p.parse_args();result=verify(a.build.resolve(),a.cpu_model)
    with a.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps({'status':result['status'],'cpu':a.cpu_model,'events':result['case']['events']}))
