#!/usr/bin/env python3
"""Execute full original semaphore blocking/switch/IRQ/return with supplied tasks.

No original instruction, return value, queue, TCB or context is substituted.
Initial platform RAM/mappings and timer MMIO/delivery remain explicit models.
"""
from pathlib import Path
import argparse,gzip,hashlib,json,struct,gc
import unicorn
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as A
from arm_elf import load
from verify_task_runtime import checked,sha,read32,write32
from verify_factory_ipc import EXPECTED
BASE=Path(__file__).resolve().parents[1]
CURRENT=0xc15bc210;NEXT=0xc15bc200;TASK=0xc15bc324;SEM=0xc15d1e6c;NOW=0xc15ca5b4;TIMER=0xc15ca5bc;DEPTH=0xc14de434
ENTRIES={0x2eac:'create',0x312c:'start',0x33e0:'terminate',0x198bbc:'sem_create',0x198eec:'wait',0x198d64:'signal',0x198cb8:'delete',0x41c8:'tick',0x4e18:'dispatch',0x4df4:'first_dispatch',0x5074:'IRQ',0x3f54:'enqueue',0x3cf0:'success_release',0x3dcc:'timeout',0x3224:'terminate_cleanup',0x198ee4:'sem_release_hook',0x3ecc:'delete_release'}
def signed(n):return n-(1<<32) if n>>31 else n
def execute(directory,cpu,scenario,trace_output=None,probe_pc=None):
    build=checked(directory);s=build['symbols'];own=bool(build.get('own_core'));entries=dict(ENTRIES)
    CURRENT=0xc15bc210;NEXT=0xc15bc200;TASK=0xc15bc324;SEM=0xc15d1e6c;NOW=0xc15ca5b4;TIMER=0xc15ca5bc;DEPTH=0xc14de434
    if own:
        core=Path(build['own_core']);checked(core);assert sha(core/'build.json')==build['own_core_build_sha256']
    else:
        blobs={n:(BASE/f'derived/factory-sequential/{n}.decompressed').read_bytes() for n in EXPECTED}
        assert {n:hashlib.sha256(v).hexdigest() for n,v in blobs.items()}==EXPECTED
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model({'946':A.UC_CPU_ARM_946,'926':A.UC_CPU_ARM_926}[cpu])
    if not own:
        u.mem_map(0x2000,0x9b0000-0x2000,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(0x2000,blobs['text']);u.mem_write(0x43f800,blobs['rodata'])
        u.mem_map(0xc09b0000,0x54000,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(0xc09b0000,blobs['data'])
    u.mem_map(0xc1400000,0x420000,UC_PROT_READ|UC_PROT_WRITE)
    load(u,(directory/'application.elf').read_bytes())
    if own:
        stride,state_off,base_off,bytes_off,id_off,slot_stride,active_off,count_off,now_off,timer_count_off,timers_off=struct.unpack('<11I',u.mem_read(s['sem_own_layout'],44))
        CURRENT=s['m1_dispatch_current'];NEXT=s['m1_dispatch_next'];TASK=s['sem_own_tasks'];SEM=s['sem_own_object'];DEPTH=s['m1_irq_depth'];NOW=s['sem_own_ipc']+timers_off+now_off
        TIMER_COUNT=s['sem_own_ipc']+timers_off+timer_count_off
        names={'m1_task_create':'create','m1_task_start':'start','m1_task_terminate':'terminate','m1_sem_wait':'wait','m1_sem_signal':'signal','m1_wait_delete':'delete','m1_ipc_tick':'tick','m1_dispatch':'dispatch','m1_dispatch_start':'first_dispatch','m1_irq_entry':'IRQ','m1_task_core_wait':'enqueue','m1_task_core_wake':'success_release','expire':'timeout'}
        entries={s[name]:label for name,label in names.items()}
    else:stride=0x74;state_off=0x23;id_off=8;count_off=0x14
    u.mem_map(0x22800000,0x20000,UC_PROT_READ|UC_PROT_WRITE)
    for base in [0x22910000,0x22a10000,0x22b10000]:u.mem_map(base,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(0x30002000,0x1000,UC_PROT_READ|UC_PROT_WRITE)
    guards=[0xc1600000,0xc1604000,0xc1608000,0xc17a0000]+([0xc16c0000] if own else [])
    for p in guards:u.mem_write(p,bytes([0xa7])*256)
    u.reg_write(A.UC_ARM_REG_CPSR,0xd2);u.reg_write(A.UC_ARM_REG_SP,0xc17a2000)
    u.reg_write(A.UC_ARM_REG_CPSR,0xdf);u.reg_write(A.UC_ARM_REG_SP,0xc1790000)
    u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_SP,0xc17f0000)
    write32(u,s['sem_scenario'],scenario)
    trace=[];writes=[];calls=[];returns=[];pending=[];done=[];windows=[];mmio=[];armed=True;pending_timer=0;injected=False;reached=set()
    probe_request=False;probe_before=None;probe_after=None
    def tasks():
        return [{'pointer':TASK+n*stride,'id':read32(u,TASK+n*stride+id_off),'state':u.mem_read(TASK+n*stride+state_off,1)[0],
                 'saved_SP':read32(u,TASK+n*stride+(0 if own else 0x70)),
                 'wait_result_pointer':0 if own else read32(u,TASK+n*stride+0x38),
                 'stack_top':read32(u,TASK+n*stride+base_off)+read32(u,TASK+n*stride+bytes_off) if own else read32(u,TASK+n*stride+0x6c)} for n in range(3)]
    def snapshot():return {'current':read32(u,CURRENT),'next':read32(u,NEXT),'tasks':tasks(),'count':read32(u,SEM+count_off),'now':struct.unpack('<Q',u.mem_read(NOW,8))[0]}
    def CPU_snapshot():
        regs=[A.UC_ARM_REG_R0,A.UC_ARM_REG_R1,A.UC_ARM_REG_R2,A.UC_ARM_REG_R3,A.UC_ARM_REG_R4,A.UC_ARM_REG_R5,A.UC_ARM_REG_R6,A.UC_ARM_REG_R7,A.UC_ARM_REG_R8,A.UC_ARM_REG_R9,A.UC_ARM_REG_R10,A.UC_ARM_REG_R11,A.UC_ARM_REG_R12,A.UC_ARM_REG_SP,A.UC_ARM_REG_LR,A.UC_ARM_REG_PC,A.UC_ARM_REG_CPSR]
        return {'registers':[u.reg_read(r) for r in regs],'current':read32(u,CURRENT),'next':read32(u,NEXT),'depth':read32(u,DEPTH),'guard':read32(u,s['m1_dispatch_disabled'] if own else 0xc15bc20c)}
    def code(m,pc,size,data):
        nonlocal probe_request,probe_before,probe_after
        reached.add(pc);current=read32(m,CURRENT);sp=m.reg_read(A.UC_ARM_REG_SP);cpsr=m.reg_read(A.UC_ARM_REG_CPSR)
        trace.append({'PC':pc,'SP':sp,'CPSR':cpsr,'current':current,'next':read32(m,NEXT),'depth':read32(m,DEPTH),'guard':read32(m,s['m1_dispatch_disabled'] if own else 0xc15bc20c)})
        if probe_pc==pc and probe_before is None:
            assert cpsr&0xff==0x13 and read32(m,DEPTH)==0
            probe_before=CPU_snapshot();probe_request=True;trace[-1]['stopped_before_instruction']=True;m.emu_stop();return
        if probe_pc==pc and probe_before is not None and probe_after is None:
            probe_after=CPU_snapshot();assert probe_after==probe_before,{'before':probe_before,'after':probe_after}
        if not own and pc==0x53ac:raise AssertionError('factory fail-stop')
        for call in list(pending):
            if pc==call['return_PC'] and current==call['current']:
                assert sp==call['entry_SP'],{'unbalanced_return':call,'SP':sp}
                returns.append({**call,'result':signed(m.reg_read(A.UC_ARM_REG_R0)),'state':snapshot()});pending.remove(call)
        if pc in entries:
            row={'name':entries[pc],'PC':pc,'current':current,'entry_SP':sp,'return_PC':m.reg_read(A.UC_ARM_REG_LR)&~1,
                 'args':[m.reg_read(r) for r in [A.UC_ARM_REG_R0,A.UC_ARM_REG_R1,A.UC_ARM_REG_R2]],'state':snapshot(),'CPSR':cpsr}
            calls.append(row)
            if row['name'] in ['wait','signal','delete','terminate','start','create']:pending.append(row)
    u.hook_add(UC_HOOK_CODE,code)
    def invalid(m,access,address,size,value,data):
        raise AssertionError({'unmapped_access':access,'address':hex(address),'PC':hex(m.reg_read(A.UC_ARM_REG_PC)),'SP':hex(m.reg_read(A.UC_ARM_REG_SP)),'last':trace[-8:]})
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    def memory_write(m,access,address,size,value,data):
        nonlocal pending_timer
        if 0xc1400000<=address<0xc1820000 or own and 0x10000000<=address<0x11000000:writes.append({'step':len(trace)-1,'PC':m.reg_read(A.UC_ARM_REG_PC),'address':address,'bytes':size,'old':bytes(m.mem_read(address,size)).hex(),'value':value,'current':read32(m,CURRENT),'CPSR':m.reg_read(A.UC_ARM_REG_CPSR)})
        if 0x22800000<=address<0x22820000 or 0x22910000<=address<0x22b11000:
            mmio.append({'kind':'write','address':address,'bytes':size,'value':value,'PC':m.reg_read(A.UC_ARM_REG_PC)})
            if injected and address==read32(m,0xc14de43c)+4:pending_timer&=value
    def memory_read(m,access,address,size,value,data):
        if 0x22800000<=address<0x22820000 or 0x22910000<=address<0x22b11000:
            if injected and address==0x22800000:write32(m,address,4)
            if injected and address==read32(m,0xc14de43c)+4:write32(m,address,pending_timer)
            mmio.append({'kind':'read','address':address,'bytes':size,'value':read32(m,address),'PC':m.reg_read(A.UC_ARM_REG_PC)})
    u.hook_add(UC_HOOK_MEM_WRITE,memory_write);u.hook_add(UC_HOOK_MEM_READ,memory_read)
    def stop(m,pc,size,data):done.append(pc);trace[-1]['stopped_before_instruction']=True;m.emu_stop()
    u.hook_add(UC_HOOK_CODE,stop,begin=s['sem_done'],end=s['sem_done'])
    def window(m,pc,size,data):
        nonlocal armed
        if armed:armed=False;windows.append(snapshot());trace[-1]['stopped_before_instruction']=True;m.emu_stop()
        else:armed=True
    u.hook_add(UC_HOOK_CODE,window,begin=s['sem_irq_window'],end=s['sem_irq_window'])
    def run(start):
        nonlocal probe_request,injected,pending_timer
        u.emu_start(start,0xffffffff,count=1_000_000)
        if probe_request:
            probe_request=False;injected=True;pending_timer=0
            pc=u.reg_read(A.UC_ARM_REG_PC);old=u.reg_read(A.UC_ARM_REG_CPSR)
            u.reg_write(A.UC_ARM_REG_CPSR,(old&~0x3f)|0x92);u.reg_write(A.UC_ARM_REG_SPSR,old);u.reg_write(A.UC_ARM_REG_LR,pc+4)
            u.emu_start(s['m1_irq_entry'] if own else 0x5074,0xffffffff,count=1_000_000)
    try:run(s['sem_boot'])
    except Exception as error:raise AssertionError({'error':str(error),'PC':hex(u.reg_read(A.UC_ARM_REG_PC)),'registers':{n:hex(u.reg_read(r)) for n,r in [('r3',A.UC_ARM_REG_R3),('r4',A.UC_ARM_REG_R4),('r5',A.UC_ARM_REG_R5),('r12',A.UC_ARM_REG_R12)]},'last':trace[-12:],'MMIO':mmio[-8:]}) from error
    while not done and len(windows)<=2:
        assert u.reg_read(A.UC_ARM_REG_PC)==s['sem_irq_window'],{'PC':u.reg_read(A.UC_ARM_REG_PC),'last':trace[-5:]}
        old=u.reg_read(A.UC_ARM_REG_CPSR);assert old&0xff==0x13
        injected=True;pending_timer=1
        u.reg_write(A.UC_ARM_REG_CPSR,(old&~0x3f)|0x92);u.reg_write(A.UC_ARM_REG_SPSR,old);u.reg_write(A.UC_ARM_REG_LR,s['sem_irq_window']+4)
        run(s['m1_irq_entry'] if own else 0x5074)
    assert done and read32(u,s['sem_failure'])==0,{'failure':read32(u,s['sem_failure']),'last':trace[-12:],'state':snapshot()}
    n=read32(u,s['sem_trace_count']);events=list(struct.unpack('<'+'I'*n,u.mem_read(s['sem_trace'],4*n)))
    expected={0:[10,20,30,31,11,21,32,50],1:[10,20,30,31,40,11,21,41,50],2:[10,20,30,31,11,21,33,50],3:[10,20,30,31,21,34,14,35,42,43,50],4:[10,20,30,31,40,11,21,41,50],5:[10,20,30,31,40,11,21,41,50]}
    assert events==expected[scenario],events
    blocked=[c for c in calls if c['name']=='enqueue'];assert len(blocked)==2
    wait_returns=[r for r in returns if r['name']=='wait'];assert len(wait_returns)==(1 if scenario==3 else 2)
    assert len(pending)==(1 if scenario==3 else 0),pending
    if scenario==3:assert pending[0]['name']=='wait' and pending[0]['current']==TASK
    final=snapshot();assert [t['state'] for t in final['tasks']]==[8,8,1]
    if own:assert read32(u,TIMER_COUNT)==0 and read32(u,s['m1_task_fault_code'])==0
    else:assert read32(u,TIMER)==TIMER and read32(u,TIMER+4)==TIMER
    assert read32(u,DEPTH)==0 and read32(u,s['m1_dispatch_disabled'] if own else 0xc15bc20c)==0
    assert final['count']==(1 if scenario==2 else 2 if scenario==4 else 0)
    for p in guards:assert bytes(u.mem_read(p,256))==bytes([0xa7])*256
    if own:
        assert {s[name] for name in ['m1_task_create','m1_task_start','m1_sem_wait','m1_task_core_wait','m1_dispatch','m1_dispatch_start','m1_task_exit']}.issubset(reached)
    else:
        assert {0x3894,0x2eac,0x312c,0x198eec,0x3f54,0x4e18,0x4df4,0x32a0,0x54ec}.issubset(reached)
        if scenario in [1,3,4,5]:assert {0x5074,0x4ecc,0x5490,0x4db8,0x41c8}.issubset(reached)
    if trace_output:
        with gzip.open(trace_output,'wt') as stream:json.dump({'instructions':trace,'writes':writes},stream,separators=(',',':'))
    if probe_pc is not None:assert probe_before is not None and probe_after==probe_before
    return {'scenario':scenario,'events':events,'final':final,'calls':calls,'returns':returns,'abandoned_waits':pending,'IRQ_delivery_boundaries':windows,'MMIO':mmio,
            'executed_instructions':sum(not x.get('stopped_before_instruction',False) for x in trace),'instruction_boundary_rows':len(trace),'executed_original_addresses':sorted({x['PC'] for x in trace if x['PC']<0x10000000 and not x.get('stopped_before_instruction',False)}),'original_routines_skipped_or_patched':[],
            'IRQ_probe':{'PC':probe_pc,'before':probe_before,'after':probe_after,'pending_timer':0} if probe_pc is not None else None,
            'own':own,'wait_results':[{'task':(r['current']-TASK)//stride+1,'result':r['result']} for r in wait_returns],
            'guards_preserved':True,'trace_gzip':str(trace_output) if trace_output else None,'trace_sha256':sha(trace_output) if trace_output else None}
def verify(directory,cpu,trace_dir,probe_save_window=False):
    trace_dir.mkdir(parents=True,exist_ok=False)
    own=bool(checked(directory).get('own_core'));cases=[]
    inputs=[(1,pc) for pc in range(0x4e3c,0x4e6c,4)] if probe_save_window else [(n,None) for n in range(6)]
    if probe_save_window:assert not own,'factory save-window offsets are not own ABI'
    for scenario,probe_pc in inputs:
        cases.append(execute(directory,cpu,scenario,trace_dir/(f'probe-{probe_pc:x}.json.gz' if probe_pc else f'scenario-{scenario}.json.gz'),probe_pc));gc.collect()
    return {'status':'full_own_sem_block_switch_resume_passed' if own else 'full_original_sem_block_switch_resume_passed','cpu':cpu,'unicorn_version':unicorn.__version__,'hardware_validation':False,
            'factory_identity':EXPECTED,'verifier_sha256':sha(Path(__file__)),'fixture_sha256':sha(directory/'application.elf'),'build_sha256':sha(directory/'build.json'),
            'scope':'IRQ_empty_pending_each_reached_unmasked_factory_dispatch_save_boundary' if probe_save_window else 'original_public_create_start_wait_signal_delete_terminate_dispatch_IRQ_timer_with_supplied_C_tasks',
            'assumptions':['platform RAM initially zero and initialized factory .data loaded','external user stacks provided by test application','IRQ delivery and MMIO register behavior synthetic','factory calls execute chosen software decoded bytes; no silicon decode oracle'],
            'cases':cases}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--cpu',choices=['946','926'],default='946');p.add_argument('--trace-dir',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--probe-save-window',action='store_true');a=p.parse_args()
    result=verify(a.build.resolve(),a.cpu,a.trace_dir.resolve(),a.probe_save_window)
    with a.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps({'status':result['status'],'cpu':a.cpu,'cases':len(result['cases'])}))
