#!/usr/bin/env python3
"""Execute corrected factory timer instructions in a bounded ARM CPU model.

No factory helper is skipped. Supplied test callbacks execute their declared
ARM instructions. Scheduler dispatch is excluded by masks/nesting, not hooks.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as A

BASE = Path(__file__).resolve().parents[1]
FACTORY_SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
NOW = 0xc15ca5b4
HEAD = 0xc15ca5bc
DEPTH = 0xc14de434
NODE = 0xc1600000
CB = 0x60000000
STOP = 0x2f00
MASK = (1 << 64) - 1
ARG_REGS = [A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3]

def sha(blob):
    return hashlib.sha256(blob).hexdigest()

class Machine:
    def __init__(self, image, cpu, now=0, cpsr=0xd3):
        self.uc=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        self.uc.ctl_set_cpu_model({'946':A.UC_CPU_ARM_946,'926':A.UC_CPU_ARM_926}[cpu])
        self.uc.mem_map(0x2000,(len(image)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
        self.uc.mem_write(0x2000,image)
        self.uc.mem_map(0xc1400000,0x420000,UC_PROT_READ|UC_PROT_WRITE)
        self.uc.mem_map(CB,4096,UC_PROT_READ|UC_PROT_EXEC)
        self.uc.mem_write(CB,struct.pack('<I',0xe12fff1e)) # supplied bx lr callback
        # Supplied ARM callback calls the ACTUAL factory relative-insertion API
        # with its own node as argument and delay0, then returns normally.
        rearm=[0xe92d4010,0xe1a04000,0xe1a00004,0xe3a01000,0xe59f200c,
               0xe1a03004,0xe59fc008,0xe12fff3c,0xe8bd8010,CB+0x100,0x4148]
        self.uc.mem_write(CB+0x100,struct.pack('<11I',*rearm))
        self.uc.reg_write(A.UC_ARM_REG_CPSR,cpsr)
        self.uc.reg_write(A.UC_ARM_REG_SP,0xc1819000)
        for i,reg in enumerate([A.UC_ARM_REG_R4,A.UC_ARM_REG_R5,A.UC_ARM_REG_R6,A.UC_ARM_REG_R7,
                                A.UC_ARM_REG_R8,A.UC_ARM_REG_R9,A.UC_ARM_REG_R10,A.UC_ARM_REG_R11]):
            self.uc.reg_write(reg,0x12340000+i)
        self.w64(NOW,now);self.w32(HEAD,HEAD);self.w32(HEAD+4,HEAD)
        self.callbacks=[];self.executed=set();self.instructions=0
        self.uc.hook_add(UC_HOOK_CODE,self.hook)
    def r32(self,address): return struct.unpack('<I',self.uc.mem_read(address,4))[0]
    def w32(self,address,value): self.uc.mem_write(address,struct.pack('<I',value&0xffffffff))
    def r64(self,address): return struct.unpack('<Q',self.uc.mem_read(address,8))[0]
    def w64(self,address,value): self.uc.mem_write(address,struct.pack('<Q',value&MASK))
    def queue(self):
        values=[];node=self.r32(HEAD);previous=HEAD
        while node!=HEAD:
            assert len(values)<64,'list cycle'
            assert self.r32(node+4)==previous,'backlink'
            values.append({'node':node,'deadline':self.r64(node+8),'argument':self.r32(node+20)})
            previous=node;node=self.r32(node)
        assert self.r32(HEAD+4)==previous,'sentinel backlink'
        return values
    def hook(self,uc,address,size,user_data):
        self.executed.add(address);self.instructions+=1
        if address in (CB,CB+0x100):
            self.callbacks.append({'address':address,'argument':uc.reg_read(A.UC_ARM_REG_R0),
                                   'now':self.r64(NOW),'depth':self.r32(DEPTH),
                                   'cpsr':uc.reg_read(A.UC_ARM_REG_CPSR),
                                   'queue_at_callback':self.queue()})
    def call(self,entry,args,stack_argument=None):
        sp=self.uc.reg_read(A.UC_ARM_REG_SP)
        before={reg:self.uc.reg_read(reg) for reg in [A.UC_ARM_REG_R4,A.UC_ARM_REG_R5,A.UC_ARM_REG_R6,
                 A.UC_ARM_REG_R7,A.UC_ARM_REG_R8,A.UC_ARM_REG_R9,A.UC_ARM_REG_R10,A.UC_ARM_REG_R11]}
        for reg,value in zip(ARG_REGS,args):self.uc.reg_write(reg,value&0xffffffff)
        if stack_argument is not None:self.w32(sp,stack_argument)
        self.uc.reg_write(A.UC_ARM_REG_LR,STOP)
        self.uc.emu_start(entry,STOP,count=100_000)
        assert self.uc.reg_read(A.UC_ARM_REG_PC)==STOP,'instruction budget'
        assert self.uc.reg_read(A.UC_ARM_REG_SP)==sp,'stack imbalance'
        assert all(self.uc.reg_read(reg)==value for reg,value in before.items()),'callee register preservation'
    def after(self,node,delay,arg,callback=CB):self.call(0x4148,[node,delay,callback,arg])
    def tick(self,wrapper=False):self.call(0x4db8 if wrapper else 0x41c8,[])
    def result(self):
        return {'now':self.r64(NOW),'queue':self.queue(),'callbacks':self.callbacks,
                'instruction_count':self.instructions,'executed_factory_addresses':sorted(a for a in self.executed if a<CB),
                'executed_supplied_callback_addresses':sorted(a for a in self.executed if a>=CB)}

def verify(cpu):
    image=(BASE/'derived/factory-sequential/text.decompressed').read_bytes()
    assert sha(image)==FACTORY_SHA
    cases=[]
    for now in [0,100,0xffffffff,MASK]:
        for delay in [-2147483648,-2,-1,0,1,10,2147483647]:
            m=Machine(image,cpu,now);m.after(NODE,delay,0x12345678)
            if delay==-1:
                assert m.r32(NODE)==NODE and m.r32(NODE+4)==NODE and m.queue()==[]
            else:
                assert m.r64(NODE+8)==(now+delay+1)&MASK
            assert m.r32(NODE+16)==CB and m.r32(NODE+20)==0x12345678
            m.tick()
            expected_due=delay!=-1 and delay<=0
            assert len(m.callbacks)==int(expected_due)
            if expected_due:assert m.callbacks[0]['argument']==0x12345678 and m.callbacks[0]['queue_at_callback']==[]
            cases.append({'kind':'signed_relative','initial_now':now,'delay':delay,
                          'expected_deadline':None if delay==-1 else (now+delay+1)&MASK,**m.result()})
    for now in [100,0xfffffffe,MASK-2,(1<<63)-2]:
        m=Machine(image,cpu,now)
        for index,delay in enumerate([3,0,1,0,2]):m.after(NODE+index*32,delay,index+1)
        assert [x['argument'] for x in m.queue()]==[2,4,3,5,1]
        for step in range(4):m.tick()
        assert [x['argument'] for x in m.callbacks]==[2,4,3,5,1]
        assert [x['now'] for x in m.callbacks]==[(now+x)&MASK for x in [1,1,2,3,4]]
        cases.append({'kind':'FIFO_order_wrap','initial_now':now,**m.result()})
    for now in [0,MASK-1]:
        for relative in [0xffffffff,0x80000000,1]:
            m=Machine(image,cpu,now);m.call(0x4188,[NODE,relative,CB,17])
            assert m.r64(NODE+8)==(now+relative+1)&MASK
            cases.append({'kind':'unsigned_relative_variant','initial_now':now,'relative':relative,**m.result()})
    for now,deadline in [(100,100),(100,99),(MASK,0),(0,1<<63)]:
        m=Machine(image,cpu,now)
        m.call(0x41b4,[NODE,deadline&0xffffffff,deadline>>32,CB],stack_argument=23)
        assert m.r64(NODE+8)==deadline and m.r32(NODE+16)==CB and m.r32(NODE+20)==23
        m.tick()
        cases.append({'kind':'absolute_variant_boundary_observation','initial_now':now,
                      'absolute_deadline':deadline,**m.result()})
    m=Machine(image,cpu,MASK-1,cpsr=0x13)
    m.after(NODE,0,NODE,callback=CB+0x100)
    for step in range(5):
        m.tick(wrapper=True)
        assert m.r32(DEPTH)==0 and m.uc.reg_read(A.UC_ARM_REG_CPSR)&0xdf==0x13
        assert m.r64(NODE+8)==(m.r64(NOW)+1)&MASK
    assert len(m.callbacks)==5 and all(x['depth']==1 and x['cpsr']&0xc0==0xc0 for x in m.callbacks)
    cases.append({'kind':'actual_callback_rearm_and_tick_wrapper','initial_now':MASK-1,**m.result()})
    # Actual task wait-release routine cancels an embedded timer event. Use
    # WAIT_SUSPENDED6 so the ordinary READY insertion branch is not selected.
    m=Machine(image,cpu,10);tcb=NODE;event=tcb+0x4c;result_pointer=NODE+0x1000
    m.w32(tcb,tcb);m.w32(tcb+4,tcb);m.w32(tcb+0x38,result_pointer)
    m.uc.mem_write(tcb+0x23,b'\x06');m.w32(result_pointer,0xabcdef01)
    m.after(event,0,31);m.after(NODE+0x100,1,32)
    m.call(0x3cf0,[tcb]);assert m.uc.mem_read(tcb+0x23,1)==b'\x04'
    assert m.r32(result_pointer)==0 and [x['argument'] for x in m.queue()]==[32]
    m.tick();m.tick();assert [x['argument'] for x in m.callbacks]==[32]
    cases.append({'kind':'actual_wait_release_cancels_embedded_event','timer_event':event,**m.result()})
    report={'status':'all_factory_timer_cpu_checks_passed','cpu_model':cpu,'unicorn_version':unicorn.__version__,
            'factory_text_sha256':sha(image),'verifier_sha256':sha(Path(__file__).read_bytes()),
            'hardware_validation':False,'helpers_skipped':[],
            'callbacks':'supplied ARM bx-lr recorder and ARM self-rearm routine, all instructions executed',
            'scheduler_scope':'dispatch branch not selected by IF mask or nesting; scheduler is not skipped by hooks',
            'cases':cases}
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpu-model',choices=['946','926'],default='946')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=verify(args.cpu_model)
    with args.output.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({'status':report['status'],'cases':len(report['cases']),'cpu_model':args.cpu_model}))
