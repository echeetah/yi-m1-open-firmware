#!/usr/bin/env python3
"""Real ARM execution of factory/open IRQ entry, callbacks and exception return.

Delivery is synthesized by explicitly setting IRQ CPSR/SPSR/LR, not a real
controller/CPU exception. MMIO reads are supplied and writes recorded, without
claiming silicon ACK semantics. Synthetic handler machine code executes fully.
No target function is skipped. Descriptor/global address ABIs are normalized.
"""
from pathlib import Path
import argparse,hashlib,json,struct,gc
import unicorn
from arm_elf import map_writable
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import arm_const as A
from verify_dispatch import bank_snapshot,read32,write32,REGS,GLOBALS,FACTORY_SHA

BASE=Path(__file__).resolve().parents[1]
TASK_A,TASK_B=0xc1600000,0xc1600100
STACK_A,FRAME_B,IRQ_TOP=0xc1701000,0xc1710000,0xc1750000
END_A,END_B=0x20000500,0x20000600
CONTROL=0xc1800000
FACTORY_PRIMARY,FACTORY_SECONDARY,FACTORY_DEPTH=0xc15cb6e4,0xc15cb2d8,0xc14de434
CONTROLLER=0x22800000

def sha(blob):return hashlib.sha256(blob).hexdigest()
def u32(value):return value&0xffffffff

def checked_build(directory,raw_name):
    report=json.loads((directory/'build.json').read_text())
    for item in report['sources']:
        if sha((BASE/item['path']).read_bytes())!=item['sha256']:raise ValueError('stale source: '+item['path'])
    raw=(directory/raw_name).read_bytes()
    if sha(raw)!=next(x['sha256'] for x in report['files'] if x['name']==raw_name):raise ValueError('stale binary: '+raw_name)
    return report,raw

class Guest:
    def __init__(self,image,own,build,fixture,handlers,cpu,cpsr=0x68000013,depth=0,guard=0,
                 different=False,index=4,handler='test_irq_clobber',publish=False,raw=False,null_current=False,controller_value=None):
        self.own=own;self.build=build;self.syms=build.get('symbols',{});self.handlers=handlers
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u=self.u
        u.ctl_set_cpu_model({'946':A.UC_CPU_ARM_946,'926':A.UC_CPU_ARM_926}[cpu])
        base=0x10000000 if own else 0x2000
        u.mem_map(base,(len(image)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(base,image)
        if own:map_writable(u,build['load_segments'])
        u.mem_map(0xc1400000,0x420000,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_map(0x20000000,0x1000,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(0x20000000,fixture)
        u.mem_map(CONTROLLER,0x1000,UC_PROT_READ|UC_PROT_WRITE)
        self.state={n:self.syms['m1_dispatch_'+n] for n in GLOBALS} if own else dict(GLOBALS)
        self.state['depth']=self.syms['m1_irq_depth'] if own else FACTORY_DEPTH
        self.primary=self.syms['m1_irq_primary'] if own else FACTORY_PRIMARY
        self.secondary=self.syms['m1_irq_secondary_table'] if own else FACTORY_SECONDARY
        self.offset=0 if own else 0x70
        self.entry=self.syms['m1_irq_entry'] if own else 0x5074
        self.direct=self.syms['m1_dispatch'] if own else 0x4e18
        self.shared_save=self.syms['m1_dispatch_from_exception'] if own else 0x4e2c
        self.index=index;self.controller_value=index if controller_value is None else controller_value;self.mmio=[];self.writes=[];self.callbacks=[];self.stops=[];self.saved_entries=0
        self.low_irq=IRQ_TOP;self.low_svc=STACK_A
        self.irq_reads=[]
        u.mem_write(STACK_A-0x100,bytes([0xa5])*0x120)
        u.mem_write(IRQ_TOP-0x400,bytes([0xa6])*0x420)
        u.mem_write(FRAME_B-0x20,bytes([0x5a])*0xa0)
        for task,fill in [(TASK_A,0x66),(TASK_B,0x77)]:u.mem_write(task,bytes([fill])*0x74)
        for n,mode in enumerate([0x1f,0x13,0x12,0x11,0x17,0x1b]):
            u.reg_write(A.UC_ARM_REG_CPSR,0xc0|mode)
            u.reg_write(A.UC_ARM_REG_SP,0xc1790000+n*0x1000)
            u.reg_write(A.UC_ARM_REG_LR,0x80001000+n*0x100)
            if mode!=0x1f:u.reg_write(A.UC_ARM_REG_SPSR,0x60000013+n*0x100)
            if mode==0x11:
                for k,r in enumerate(REGS[8:]):u.reg_write(r,0xf1800000+k*0x10101)
            if mode==0x12:u.reg_write(A.UC_ARM_REG_SP,IRQ_TOP)
        u.reg_write(A.UC_ARM_REG_CPSR,cpsr);u.reg_write(A.UC_ARM_REG_SP,STACK_A)
        u.reg_write(A.UC_ARM_REG_LR,0x87654320);u.reg_write(A.UC_ARM_REG_PC,END_A)
        for n,r in enumerate(REGS):u.reg_write(r,0x51000000+n*0x10203)
        # Writing an even PC through Unicorn can clear T; restore the requested
        # interrupted state after all debug-register initialization.
        u.reg_write(A.UC_ARM_REG_CPSR,cpsr)
        self.initial=self.snapshot()
        target=[0x62000000+n*0x10305 for n in range(19)]
        target[12:19]=[0x02030405,0xc1781230,0x34567890,0x456789a0,0x60000013,0x778899aa,END_B]
        self.target=target;u.mem_write(FRAME_B,struct.pack('<19I',*target))
        write32(u,TASK_A+self.offset,0xdead0000);write32(u,TASK_B+self.offset,FRAME_B)
        for name,value in [('current',0 if null_current else TASK_A),('next',TASK_B if different else TASK_A),
                           ('disabled',u32(guard)),('context_mode',0x10203040),('idle_blocked',0),('depth',u32(depth))]:write32(u,self.state[name],value)
        self.before_state={n:read32(u,a) for n,a in self.state.items()}
        write32(u,0xc14de47c,CONTROLLER) # factory initialization already established; no helper skipped
        write32(u,CONTROL,self.state['next']);write32(u,CONTROL+4,TASK_B);write32(u,CONTROL+8,int(publish))
        self.handler_name=handler
        address=handlers[handler] if handler else 0
        if handler=='test_irq_thumb':address|=1
        wrapper=self.syms['m1_irq_wrapper'] if own else 0x4ecc
        write32(u,self.primary+4*index,address if raw else wrapper)
        write32(u,self.secondary+4*index,address)
        by_address={a:n for n,a in self.state.items()}
        def memory_write(machine,access,address,size,value,data):
            if address in by_address:self.writes.append({'global':by_address[address],'value':value,'bytes':size,'masks':machine.reg_read(A.UC_ARM_REG_CPSR)&0xc0})
            if CONTROLLER<=address<CONTROLLER+0x1000:
                self.mmio.append({'operation':'write','address':address,'bytes':size,'value':value,
                                  'masks':machine.reg_read(A.UC_ARM_REG_CPSR)&0xc0})
            if IRQ_TOP-0x400<=address<IRQ_TOP:self.low_irq=min(self.low_irq,address)
            if STACK_A-0x100<=address<STACK_A:self.low_svc=min(self.low_svc,address)
        def memory_read(machine,access,address,size,value,data):
            if CONTROLLER<=address<CONTROLLER+0x1000:
                if address==CONTROLLER:write32(machine,address,self.controller_value)
                self.mmio.append({'operation':'read','address':address,'bytes':size,'value':read32(machine,address)})
                self.irq_reads.append(self.index)
        u.hook_add(UC_HOOK_MEM_WRITE,memory_write);u.hook_add(UC_HOOK_MEM_READ,memory_read)
        def callback(machine,address,size,data):
            self.callbacks.append({'entry':address,'r0':machine.reg_read(A.UC_ARM_REG_R0),
                                   'r1':machine.reg_read(A.UC_ARM_REG_R1),
                                   'saved_status':read32(machine,machine.reg_read(A.UC_ARM_REG_R1)) if not raw else None,
                                   'depth':read32(machine,self.state['depth']),
                                   'mode_masks':machine.reg_read(A.UC_ARM_REG_CPSR)&0xff,
                                   'sp':machine.reg_read(A.UC_ARM_REG_SP)})
        for name in ['test_irq_clobber','test_irq_raw_valid','test_irq_raw_invalid','test_irq_nested','test_irq_thumb']:
            addr=handlers[name]&~1;u.hook_add(UC_HOOK_CODE,callback,begin=addr,end=addr)
        def endpoint(machine,address,size,data):self.stops.append(address);machine.emu_stop()
        for address in [END_A,END_B]:u.hook_add(UC_HOOK_CODE,endpoint,begin=address,end=address)
        def saved_entry(machine,address,size,data):self.saved_entries+=1
        u.hook_add(UC_HOOK_CODE,saved_entry,begin=self.shared_save,end=self.shared_save)
    def snapshot(self):
        u=self.u
        return {'r0_r12':[u.reg_read(r) for r in REGS],'pc':u.reg_read(A.UC_ARM_REG_PC),
                'cpsr':u.reg_read(A.UC_ARM_REG_CPSR),'banks':bank_snapshot(u)}
    def run(self,address):
        u=self.u;u.emu_start(address|int(bool(u.reg_read(A.UC_ARM_REG_CPSR)&0x20)),0xffffffff,count=20_000)
        return u.reg_read(A.UC_ARM_REG_PC)
    def inject(self,pc=None,index=None):
        u=self.u;old=u.reg_read(A.UC_ARM_REG_CPSR)
        if pc is None:pc=u.reg_read(A.UC_ARM_REG_PC)
        if index is not None:self.index=index;self.controller_value=index
        # Hardware-equivalent state is explicitly synthesized. I set, T clear;
        # F and NZCV/Q preserved; interrupted banked LR is NOT magically saved.
        u.reg_write(A.UC_ARM_REG_CPSR,(old&~0x3f)|0x92)
        u.reg_write(A.UC_ARM_REG_SPSR,old);u.reg_write(A.UC_ARM_REG_LR,pc+4)
        return self.run(self.entry)
    def assert_common(self):
        u=self.u
        assert bytes(u.mem_read(IRQ_TOP-0x400,0x20))==bytes([0xa6])*0x20
        assert bytes(u.mem_read(IRQ_TOP,0x20))==bytes([0xa6])*0x20
        assert bytes(u.mem_read(STACK_A-0x100,0x80))==bytes([0xa5])*0x80
        assert bytes(u.mem_read(STACK_A,0x20))==bytes([0xa5])*0x20
        assert bytes(u.mem_read(FRAME_B-0x20,0x20))==bytes([0x5a])*0x20
        assert bytes(u.mem_read(FRAME_B+0x4c,0x34))==bytes([0x5a])*0x34
        assert self.snapshot()['banks']['irq']['sp']==IRQ_TOP
        for row in self.writes:
            if row['global']=='disabled' and row['value']==0:assert row['masks']==0xc0
        for bank in ['fiq','abt','und']:assert self.snapshot()['banks'][bank]==self.initial['banks'][bank]
        expected_a=bytearray([0x66]*0x74);expected_b=bytearray([0x77]*0x74)
        struct.pack_into('<I',expected_a,self.offset,STACK_A-0x4c if self.saved_entries else 0xdead0000)
        struct.pack_into('<I',expected_b,self.offset,FRAME_B)
        assert bytes(u.mem_read(TASK_A,0x74))==bytes(expected_a)
        assert bytes(u.mem_read(TASK_B,0x74))==bytes(expected_b)
    def result(self):
        u=self.u
        return {'cpu':self.snapshot(),'globals':{n:read32(u,a) for n,a in self.state.items()},
                'frame_a':bytes(u.mem_read(STACK_A-0x4c,0x4c)).hex(),
                'frame_b':bytes(u.mem_read(FRAME_B,0x4c)).hex(),'mmio':self.mmio,'writes':self.writes,
                'callbacks':self.callbacks,'shared_save_entries':self.saved_entries,
                'irq_stack_bytes':IRQ_TOP-self.low_irq,'svc_stack_bytes':STACK_A-self.low_svc}


def positive(guest,cpsr,depth,guard,different,index,raw,handler):
    guest.inject();u=guest.u;can_switch=depth==guard==0 and cpsr&0xc0==0 and different
    assert u.reg_read(A.UC_ARM_REG_PC)==(END_B if can_switch else END_A)
    assert guest.mmio==[{'operation':'read','address':CONTROLLER,'bytes':4,'value':guest.controller_value},
                        {'operation':'write','address':CONTROLLER+4+4*(index>>5),'bytes':4,
                         'value':u32(~(1<<(index&31))),'masks':0xc0}]
    guest.assert_common();after=guest.snapshot()
    assert bytes(u.mem_read(FRAME_B,0x4c))==struct.pack('<19I',*guest.target)
    if index==31:assert not guest.callbacks
    elif not raw:
        assert len(guest.callbacks)==1
        callback=guest.callbacks[0]
        assert callback['r0']==index and callback['r1']==IRQ_TOP-12
        assert callback['saved_status']==cpsr and callback['depth']==u32(depth+1),(callback,cpsr,depth,handler)
        assert callback['mode_masks']==(0xf2 if handler=='test_irq_thumb' else 0xd2) and callback['sp']%8==0
    assert read32(u,guest.state['depth'])==u32(depth)
    assert guest.saved_entries==int(can_switch)
    if can_switch:
        expected=guest.initial['r0_r12'][:12]+[0x10203040,guest.initial['banks']['user']['sp'],
                   guest.initial['banks']['user']['lr'],guest.initial['banks']['svc']['lr'],
                   cpsr,guest.initial['r0_r12'][12],END_A]
        assert bytes(u.mem_read(STACK_A-0x4c,0x4c))==struct.pack('<19I',*expected)
        assert read32(u,TASK_A+guest.offset)==STACK_A-0x4c
        assert after['r0_r12']==guest.target[:12]+[guest.target[17]]
        assert after['cpsr']==guest.target[16]
        assert after['banks']['svc']['sp']==FRAME_B+0x4c
        assert after['banks']['svc']['lr']==guest.target[15]
    else:
        assert read32(u,TASK_A+guest.offset)==0xdead0000
        assert after['r0_r12']==guest.initial['r0_r12']
        assert after['cpsr']==cpsr and after['banks']['user']==guest.initial['banks']['user']
        assert after['banks']['svc']['sp']==STACK_A and after['banks']['svc']['lr']==guest.initial['banks']['svc']['lr']
    result=guest.result();result['interrupted_A_resume_verified']=False
    if can_switch:
        write32(u,guest.state['next'],TASK_A);u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_LR,END_B)
        guest.run(guest.direct);restored=guest.snapshot()
        assert restored['pc']==END_A and restored['cpsr']==cpsr
        assert restored['r0_r12']==guest.initial['r0_r12']
        assert restored['banks']['svc']['sp']==STACK_A
        assert restored['banks']['svc']['lr']==guest.initial['banks']['svc']['lr']
        assert restored['banks']['user']==guest.initial['banks']['user']
        result['interrupted_A_resume_verified']=True
    return result


def nested(guest):
    u=guest.u;window=guest.handlers['test_irq_nested_window'];stopped=[]
    def checkpoint(machine,address,size,data):
        if not stopped:stopped.append(address);machine.emu_stop()
    u.hook_add(UC_HOOK_CODE,checkpoint,begin=window,end=window)
    guest.inject();assert u.reg_read(A.UC_ARM_REG_PC)==window
    assert read32(u,guest.state['depth'])==1
    before=guest.snapshot();saved_sp=before['banks']['irq']['sp'];writes_before=guest.saved_entries
    # Inner slot5 uses the ordinary synthetic clobbering callback.
    wrapper=guest.syms['m1_irq_wrapper'] if guest.own else 0x4ecc
    write32(u,guest.primary+20,wrapper);write32(u,guest.secondary+20,guest.handlers['test_irq_clobber'])
    inner_return=[]
    def inner_endpoint(machine,address,size,data):
        if stopped and len(inner_return)==0:inner_return.append(address);machine.emu_stop()
    hook=u.hook_add(UC_HOOK_CODE,inner_endpoint,begin=window,end=window)
    guest.inject(pc=window,index=5)
    assert u.reg_read(A.UC_ARM_REG_PC)==window and read32(u,guest.state['depth'])==1
    assert guest.snapshot()['r0_r12']==before['r0_r12'] and guest.snapshot()['cpsr']==before['cpsr']
    assert guest.snapshot()['banks']['irq']['sp']==saved_sp and guest.saved_entries==writes_before
    u.hook_del(hook);guest.run(window)
    assert u.reg_read(A.UC_ARM_REG_PC)==END_B and read32(u,guest.state['depth'])==0
    assert guest.saved_entries==1;guest.assert_common()
    assert [row['value'] for row in guest.writes if row['global']=='depth']==[1,2,1,0]
    assert [row['r0'] for row in guest.callbacks]==[4,5]
    assert all(row['sp']%8==0 for row in guest.callbacks)
    result=guest.result()
    write32(u,guest.state['next'],TASK_A);u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_LR,END_B)
    guest.run(guest.direct);after=guest.snapshot()
    assert after['pc']==END_A and after['r0_r12']==guest.initial['r0_r12'] and after['cpsr']==guest.initial['cpsr']
    assert after['banks']['svc']['sp']==STACK_A and after['banks']['svc']['lr']==guest.initial['banks']['svc']['lr']
    result['nested_depth_sequence']=[1,2,1,0];result['interrupted_A_resume_verified']=True
    return result


def partial_save_interrupt(guest,checkpoint_offset=16):
    u=guest.u;checkpoint=guest.shared_save+checkpoint_offset;paused=[]
    u.reg_write(A.UC_ARM_REG_LR,END_A);guest.initial=guest.snapshot()
    def pause(machine,address,size,data):
        if not paused:paused.append(address);machine.emu_stop()
    u.hook_add(UC_HOOK_CODE,pause,begin=checkpoint,end=checkpoint)
    guest.run(guest.direct)
    assert u.reg_read(A.UC_ARM_REG_PC)==checkpoint
    assert read32(u,guest.state['disabled'])==1 and guest.saved_entries==1
    before=guest.snapshot();assert before['cpsr']&0xff==0x13
    returned=[]
    def irq_done(machine,address,size,data):
        if not returned:returned.append(address);machine.emu_stop()
    hook=u.hook_add(UC_HOOK_CODE,irq_done,begin=checkpoint,end=checkpoint)
    guest.inject(pc=checkpoint)
    assert u.reg_read(A.UC_ARM_REG_PC)==checkpoint and guest.saved_entries==1
    after=guest.snapshot()
    assert after['r0_r12']==before['r0_r12'] and after['cpsr']==before['cpsr']
    assert after['banks']['svc']['sp']==before['banks']['svc']['sp']
    assert after['banks']['svc']['lr']==before['banks']['svc']['lr']
    u.hook_del(hook);guest.run(checkpoint)
    assert u.reg_read(A.UC_ARM_REG_PC)==END_B and guest.saved_entries==1
    expected=guest.initial['r0_r12'][:12]+[0x10203040,guest.initial['banks']['user']['sp'],
               guest.initial['banks']['user']['lr'],END_A,guest.initial['cpsr']&~0xc0,
               guest.initial['r0_r12'][12],END_A]
    assert bytes(u.mem_read(STACK_A-0x4c,0x4c))==struct.pack('<19I',*expected)
    guest.assert_common();result=guest.result()
    # IRQ-bank scratch LR holds this guest's internal checkpoint address.
    assert result['cpu']['banks']['irq']['lr']==checkpoint
    result['cpu']['banks']['irq']['lr']='internal_save_checkpoint'
    write32(u,guest.state['next'],TASK_A);u.reg_write(A.UC_ARM_REG_CPSR,0xd3);u.reg_write(A.UC_ARM_REG_LR,END_B)
    guest.run(guest.direct);after=guest.snapshot()
    assert after['r0_r12']==guest.initial['r0_r12'] and after['pc']==END_A
    assert after['cpsr']==guest.initial['cpsr']&~0xc0
    assert after['banks']['svc']['sp']==STACK_A and after['banks']['svc']['lr']==END_A
    result['checkpoint_offset']=checkpoint_offset
    result['partial_save_restored_before_continuation']=True
    result['duplicate_save_prevented']=True
    result['interrupted_A_resume_verified']=True
    return result


def registration(guest):
    u=guest.u;cases=[];stop=0x20000f00;packet=CONTROL+0x100
    # Exercise the actual C/stock implementations with scheduler eligibility
    # suppressed by current==next. This excludes vendor autobind dispatch.
    entry=guest.syms['m1_irq_bind'] if guest.own else 0x51c8
    for index in [0,31,127,128,255,256,0xffffffff]:
        for attr,handler in [(None,0),(0,0x20000000),(1,0x20000000),
                             (1,guest.handlers['test_irq_thumb']|1),(1,0),
                             (2,0x20000000),(3,0x20000000),(0x80000001,0x20000000)]:
            for mask in [0,0x40,0x80,0xc0]:
                u.reg_write(A.UC_ARM_REG_CPSR,0x13|mask);u.reg_write(A.UC_ARM_REG_SP,STACK_A)
                u.reg_write(A.UC_ARM_REG_LR,stop);u.reg_write(A.UC_ARM_REG_R0,index)
                write32(u,packet,attr or 0);write32(u,packet+4,handler)
                u.reg_write(A.UC_ARM_REG_R1,packet if attr is not None else 0)
                for n,r in enumerate(REGS[4:12]):u.reg_write(r,0x71000000+n*0x10203)
                preserved=[u.reg_read(r) for r in REGS[4:12]];banks_before=bank_snapshot(u)
                tables_before=bytes(u.mem_read(guest.primary,1024))+bytes(u.mem_read(guest.secondary,1024))
                u.emu_start(entry,stop,count=5000);assert u.reg_read(A.UC_ARM_REG_PC)==stop
                result=u32(u.reg_read(A.UC_ARM_REG_R0));expected=u32(-17 if index>=256 else -11 if attr is not None and attr&~1 else 0)
                assert result==expected and u.reg_read(A.UC_ARM_REG_CPSR)&0xff==0x13|mask
                assert [u.reg_read(r) for r in REGS[4:12]]==preserved
                assert u.reg_read(A.UC_ARM_REG_SP)==STACK_A
                banks_after=bank_snapshot(u)
                for bank in ['user','irq','fiq','abt','und']:assert banks_after[bank]==banks_before[bank]
                if expected!=0:assert tables_before==bytes(u.mem_read(guest.primary,1024))+bytes(u.mem_read(guest.secondary,1024))
                else:
                    table_expected=bytearray(tables_before)
                    if attr is None:
                        struct.pack_into('<I',table_expected,4*index,0);struct.pack_into('<I',table_expected,1024+4*index,0)
                    elif attr==0:struct.pack_into('<I',table_expected,4*index,handler)
                    else:
                        wrapper=guest.syms['m1_irq_wrapper' if index<128 else 'm1_irq_wrapper_preframed'] if guest.own else (0x4ecc if index<128 else 0x4ec4)
                        struct.pack_into('<I',table_expected,4*index,wrapper);struct.pack_into('<I',table_expected,1024+4*index,handler)
                    assert bytes(table_expected)==bytes(u.mem_read(guest.primary,1024))+bytes(u.mem_read(guest.secondary,1024))
                primary=read32(u,guest.primary+4*index) if index<256 else None
                secondary=read32(u,guest.secondary+4*index) if index<256 else None
                if attr==1 and index<256:
                    expected_wrapper=guest.syms['m1_irq_wrapper' if index<128 else 'm1_irq_wrapper_preframed'] if guest.own else (0x4ecc if index<128 else 0x4ec4)
                    assert primary==expected_wrapper and secondary==handler;primary='wrapped' if index<128 else 'preframed'
                if attr==0 and index<256:assert primary==handler
                if attr is None and index<256:assert primary==secondary==0
                normal=guest.syms['m1_irq_wrapper'] if guest.own else 0x4ecc
                preframed=guest.syms['m1_irq_wrapper_preframed'] if guest.own else 0x4ec4
                if primary==normal:primary='wrapped'
                if primary==preframed:primary='preframed'
                cases.append({'index':index,'attributes':attr,'handler':handler,'initial_masks':mask,'result':result,'primary':primary,'secondary':secondary})
    return cases


def verify(build_dir,fixture_dir,cpu):
    build,image=checked_build(build_dir,'emulator-fixture.raw');fb,fixture=checked_build(fixture_dir,'irq-handlers.raw')
    factory=(BASE/'derived/factory-sequential/text.decompressed').read_bytes();assert sha(factory)==FACTORY_SHA
    report={'scope':'real_IRQ_ARM_instructions_and_synthetic_handlers; synthesized_delivery_and_MMIO_not_hardware',
            'cpu_model':cpu,'unicorn_version':unicorn.__version__,'hardware_validation':False,
            'factory_sha256':sha(factory),'own_fixture_sha256':sha(image),'handler_fixture_sha256':sha(fixture),
            'verifier_sha256':sha(Path(__file__).read_bytes()),'shared_helper_sha256':sha((BASE/'tools/verify_dispatch.py').read_bytes()),
            'assumptions':['explicit synthesized IRQ entry state, not automatic interrupt delivery',
                           'controller binding22800000 established, MMIO input supplied; write semantics unmodeled',
                           'valid current when rescheduling allowed; all IRQ stack tops8-byte aligned',
                           'synthetic callback bodies execute; no target routine skipped',
                           'own leaf ACK uses less temporary IRQ stack than factory helper chain; high-water recorded separately',
                           'FIQ delivery/task context excluded'],
            'cases':[]}
    def pair(**kwargs):return [Guest(data,own,b,fixture,fb['symbols'],cpu,**kwargs) for data,own,b in [(factory,False,{}),(image,True,build)]]
    profiles=[]
    # All128 ACK indices include special31 skip and four ACK banks.
    for index in range(128):profiles.append(dict(index=index))
    # Complete selected gate Cartesian product; includes counterfactual invalid
    # negative counters and masked IRQ delivery to audit branch semantics only.
    for depth in [-1,0,1]:
        for guard in [-1,0,1]:
            for masks in [0,0x40,0x80,0xc0]:
                for different in [False,True]:profiles.append(dict(depth=depth,guard=guard,cpsr=0xa8000013|masks,different=different))
    for cpsr in [0x13,0x33,0x68000033]:profiles.append(dict(cpsr=cpsr,different=True))
    profiles.extend([dict(raw=True,handler='test_irq_raw_valid'),dict(handler='test_irq_thumb'),
                     dict(null_current=True,guard=1),dict(index=4,controller_value=0xffffff84)])
    for n,profile in enumerate(profiles):
        f,o=pair(**profile)
        kwargs={k:profile.get(k,v) for k,v in dict(cpsr=0x68000013,depth=0,guard=0,different=False,index=4,raw=False,handler='test_irq_clobber').items()}
        fr=positive(f,**kwargs);own=positive(o,**kwargs)
        stack_usage={'factory':fr.pop('irq_stack_bytes'),'open':own.pop('irq_stack_bytes')}
        assert fr==own,'IRQ result mismatch: '+str(profile)
        report['cases'].append({'inputs':profile,'result':own,'IRQ_stack_usage_bytes':stack_usage})
        if n%24==0:gc.collect()
    f,o=pair(handler='test_irq_nested',publish=True)
    fr=nested(f);own=nested(o);assert fr==own
    report['nested_case']=own
    report['IRQ_over_partial_dispatch_save']=[]
    for offset in range(0x10,0x40,4):
        f,o=pair(cpsr=0x680000d3,different=True)
        fr=partial_save_interrupt(f,offset);own=partial_save_interrupt(o,offset);assert fr==own
        report['IRQ_over_partial_dispatch_save'].append(own)
    f,o=pair();a=registration(f);b=registration(o);assert a==b
    report['registration_cases']=b
    # Invalid raw AAPCS handler is a negative ABI control for both implementations.
    raw=[]
    for g in pair(raw=True,handler='test_irq_raw_invalid'):
        g.inject();assert g.u.reg_read(A.UC_ARM_REG_PC)==END_A
        assert g.snapshot()['r0_r12'][:3]!=g.initial['r0_r12'][:3]
        raw.append(g.snapshot()['r0_r12'][:3])
    assert raw[0]==raw[1];report['raw_ABI_negative_control']={'returned':True,'r0_r2_corruption_detected':True}
    # Null handler/current are unsupported states, checked as explicit failures.
    failures=[]
    for name,params in [('null_handler',dict(handler=None,raw=True)),
                        ('null_current_unprotected',dict(null_current=True))]:
        observed=[]
        for g in pair(**params):
            try:g.inject();raise AssertionError('invalid state unexpectedly returned')
            except unicorn.UcError as exc:observed.append(exc.errno)
        assert observed[0]==observed[1]
        failures.append({'state':name,'factory_and_open_error':observed[0]})
    report['unsupported_state_controls']=failures
    mutations=[]
    for name,params,needle,replacement,expected_pc in [
        ('missing_FIQ_mask_gate',dict(cpsr=0x53,different=True),bytes.fromhex('c0001ce3'),bytes.fromhex('80001ce3'),END_B),
        ('wrong_ACK_bank_shift',dict(index=64),bytes.fromhex('a012a0e1'),bytes.fromhex('2012a0e1'),END_A)]:
        g=pair(**params)[1]
        start=g.syms['m1_irq_return' if name=='missing_FIQ_mask_gate' else 'm1_irq_controller_ack']
        pos=image.find(needle,start-0x10000000,start-0x10000000+0x100)
        assert pos>=0,'mutation site absent: '+name
        g.u.mem_write(0x10000000+pos,replacement);g.inject()
        assert g.u.reg_read(A.UC_ARM_REG_PC)==expected_pc
        if name=='missing_FIQ_mask_gate':assert g.saved_entries==1
        else:assert g.mmio[-1]['address']!=CONTROLLER+4+4*(64>>5)
        mutations.append({'change':name,'guest_reached_task':True,'wrong_behavior_detected':True,'files_modified':False})
    report['mutation_controls']=mutations
    report['status']='all_controlled_IRQ_checks_passed'
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--fixture',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--cpu-model',choices=['946','926'],default='946');args=parser.parse_args()
    report=verify(args.build.resolve(),args.fixture.resolve(),args.cpu_model)
    with args.output.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({'status':report['status'],'cases':len(report['cases']),'registration_cases':len(report['registration_cases']),'cpu_model':args.cpu_model}))
