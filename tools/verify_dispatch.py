#!/usr/bin/env python3
"""Execute real factory/open direct dispatch with banked-register comparisons.

No handler or platform function is skipped. Scheduled-task publication in idle
cases is an explicitly synthetic interrupt producer; real IRQ entry is NOT run.
Our global symbols and saved-frame-at-offset-zero descriptor intentionally use
an independent ABI. Frame bytes and task-visible CPU results are compared.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct

import unicorn
from arm_elf import map_writable
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as A

BASE = Path(__file__).resolve().parents[1]
FACTORY_SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
REGS = [getattr(A, f'UC_ARM_REG_R{i}') for i in range(13)]
TASK_A, TASK_B = 0xc1600000, 0xc1600100
STACK_A, FRAME_B = 0xc1701000, 0xc1710000
BOOT_STACK = 0xc15cb2d8
RETURN_A, ENTRY_B = 0x20000100, 0x20000200
GLOBALS = {'current': 0xc15bc210, 'next': 0xc15bc200,
           'disabled': 0xc15bc20c, 'context_mode': 0xc15cb6d8,
           'idle_blocked': 0xc1557b44}


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def words(blob):
    return list(struct.unpack('<' + 'I' * (len(blob)//4), blob))


def write32(uc, address, value):
    uc.mem_write(address, struct.pack('<I', value))


def read32(uc, address):
    return struct.unpack('<I', uc.mem_read(address, 4))[0]


def bank_snapshot(uc):
    cpsr = uc.reg_read(A.UC_ARM_REG_CPSR)
    result = {}
    for name, mode in [('user', 0x1f), ('svc', 0x13), ('irq', 0x12), ('fiq', 0x11), ('abt', 0x17), ('und', 0x1b)]:
        uc.reg_write(A.UC_ARM_REG_CPSR, 0xc0 | mode)
        item = {'sp': uc.reg_read(A.UC_ARM_REG_SP), 'lr': uc.reg_read(A.UC_ARM_REG_LR)}
        if name == 'fiq':
            item['r8_r12'] = [uc.reg_read(reg) for reg in REGS[8:]]
        if name != 'user':
            item['spsr'] = uc.reg_read(A.UC_ARM_REG_SPSR)
        result[name] = item
    uc.reg_write(A.UC_ARM_REG_CPSR, cpsr)
    return result


def snapshot(uc, state):
    return {'r0_r12': [uc.reg_read(reg) for reg in REGS],
            'pc': uc.reg_read(A.UC_ARM_REG_PC), 'cpsr': uc.reg_read(A.UC_ARM_REG_CPSR),
            'banks': bank_snapshot(uc),
            'globals': {name: read32(uc, addr) for name, addr in state.items()}}


def make_machine(image, base, own, symbols, cpu, initial_cpsr, target_cpsr,
                 kind, idle_blocked=0, idle_rounds=0, mutate_mask=False, stack_skew=0, null_initial_current=False, load_segments=None):
    stack_a = STACK_A + stack_skew
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model({'946': A.UC_CPU_ARM_946, '926': A.UC_CPU_ARM_926}[cpu])
    uc.mem_map(base, (len(image)+4095)&~4095, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(base, image)
    if own:
        map_writable(uc,load_segments or [{'address':symbols['m1_dispatch_current']&~4095,'memory_bytes':4096,'file_bytes':0,'flags':6}])
    uc.mem_map(0xc1400000, 0x420000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(0x20000000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    # Memory canaries around frames and descriptors detect over-wide saves.
    uc.mem_write(stack_a-0x80, bytes([0xa5])*0xa0)
    uc.mem_write(FRAME_B-0x20, bytes([0x5a])*0xa0)
    uc.mem_write(TASK_A, bytes([0x66])*0x74)
    uc.mem_write(TASK_B, bytes([0x77])*0x74)
    for index, mode in enumerate([0x1f, 0x13, 0x12, 0x11, 0x17, 0x1b]):
        uc.reg_write(A.UC_ARM_REG_CPSR, 0xc0 | mode)
        uc.reg_write(A.UC_ARM_REG_SP, 0xc1790000 + index*0x1000)
        uc.reg_write(A.UC_ARM_REG_LR, 0x80001000 + index*0x100)
        if mode != 0x1f:
            uc.reg_write(A.UC_ARM_REG_SPSR, 0x60000013 + index*0x100)
        if mode == 0x11:
            for n, reg in enumerate(REGS[8:]):
                uc.reg_write(reg, 0xf1800000 + n*0x010101)
    uc.reg_write(A.UC_ARM_REG_CPSR, initial_cpsr)
    uc.reg_write(A.UC_ARM_REG_SP, stack_a)
    uc.reg_write(A.UC_ARM_REG_LR, RETURN_A)
    for n, reg in enumerate(REGS):
        uc.reg_write(reg, 0x51000000 + n*0x010203)
    target = [0x62000000 + n*0x010305 for n in range(19)]
    target[12] = 0x02030405
    target[13] = 0xc1781230
    target[14] = 0x34567890
    target[15] = 0x456789a0
    target[16] = target_cpsr
    target[18] = ENTRY_B
    uc.mem_write(FRAME_B, struct.pack('<19I', *target))
    state = {name: symbols['m1_dispatch_' + name] for name in GLOBALS} if own else GLOBALS
    offset = 0 if own else 0x70
    write32(uc, TASK_A+offset, 0xdead0000)
    write32(uc, TASK_B+offset, FRAME_B)
    for name, value in [('current', 0 if null_initial_current else TASK_A), ('next', 0 if idle_rounds else TASK_B),
                        ('disabled', 0), ('context_mode', 0x10203040), ('idle_blocked', idle_blocked)]:
        write32(uc, state[name], value)
    if kind == 'first':
        uc.reg_write(A.UC_ARM_REG_R0, BOOT_STACK)
    initial = snapshot(uc, state)
    trace = []; idle_calls = []; windows = []
    by_address = {addr: name for name, addr in state.items()}

    def stores(machine, access, address, size, value, data):
        if address in by_address:
            trace.append({'global': by_address[address], 'value': value, 'bytes': size})

    uc.hook_add(UC_HOOK_MEM_WRITE, stores)
    idle_entry = symbols['m1_dispatch_idle'] if own else 0x2370

    def idle(machine, address, size, data):
        idle_calls.append({'cpsr': machine.reg_read(A.UC_ARM_REG_CPSR),
                           'sp_mod8': machine.reg_read(A.UC_ARM_REG_SP) % 8,
                           'current': read32(machine, state['current']),
                           'disabled': read32(machine, state['disabled'])})

    uc.hook_add(UC_HOOK_CODE, idle, begin=idle_entry, end=idle_entry)
    # Find MSR CPSR_c,#0x13 in selection loop. Its successor is the unmasked
    # window: inject the synthetic next pointer on the next instruction.
    dispatch_entry = symbols['m1_dispatch'] if own else 0x4e18
    scan_start = dispatch_entry-base
    scan = image[scan_start:scan_start+0xb0]
    candidates = [dispatch_entry+i for i in range(0,len(scan)-3,4)
                  if scan[i:i+4] == bytes.fromhex('13f021e3')]
    window_pc = candidates[-1] + 4

    def window(machine, address, size, data):
        windows.append({'cpsr': machine.reg_read(A.UC_ARM_REG_CPSR),
                        'current': read32(machine,state['current']),
                        'disabled': read32(machine,state['disabled'])})
        if len(windows) == idle_rounds:
            write32(machine, state['next'], TASK_B)

    uc.hook_add(UC_HOOK_CODE, window, begin=window_pc, end=window_pc)
    if mutate_mask:
        needle = bytes.fromhex('c0c0cce3')
        where = image.find(needle, dispatch_entry-base, dispatch_entry-base+0x40)
        if where < 0: raise AssertionError('mask mutation site absent')
        uc.mem_write(base+where, bytes.fromhex('80c0cce3'))
    start = symbols['m1_dispatch_start' if kind == 'first' else 'm1_dispatch'] if own else (0x4df4 if kind=='first' else 0x4e18)
    uc.emu_start(start, ENTRY_B, count=10_000)
    if uc.reg_read(A.UC_ARM_REG_PC) != ENTRY_B:
        raise AssertionError('dispatcher did not reach target before instruction budget')
    final = snapshot(uc, state)
    frame_a = bytes(uc.mem_read(stack_a-0x4c,0x4c))
    if kind == 'direct':
        expected = initial['r0_r12'][:12] + [0x10203040, initial['banks']['user']['sp'],
                    initial['banks']['user']['lr'], RETURN_A, initial_cpsr & ~0xc0,
                    initial['r0_r12'][12], RETURN_A]
        if not mutate_mask:
            assert frame_a == struct.pack('<19I',*expected)
        assert read32(uc,TASK_A+offset) == stack_a-0x4c
        assert bytes(uc.mem_read(stack_a-0x80,0x34)) == bytes([0xa5])*0x34
        assert bytes(uc.mem_read(stack_a,0x20)) == bytes([0xa5])*0x20
    else:
        assert read32(uc,TASK_A+offset) == 0xdead0000
    descriptor_a = bytearray([0x66]*0x74)
    struct.pack_into('<I',descriptor_a,offset,stack_a-0x4c if kind=='direct' else 0xdead0000)
    descriptor_b = bytearray([0x77]*0x74)
    struct.pack_into('<I',descriptor_b,offset,FRAME_B)
    assert bytes(uc.mem_read(TASK_A,0x74)) == bytes(descriptor_a)
    assert bytes(uc.mem_read(TASK_B,0x74)) == bytes(descriptor_b)
    assert bytes(uc.mem_read(FRAME_B-0x20,0x20)) == bytes([0x5a])*0x20
    assert bytes(uc.mem_read(FRAME_B+0x4c,0x34)) == bytes([0x5a])*0x34
    assert bytes(uc.mem_read(FRAME_B,0x4c)) == struct.pack('<19I',*target)
    assert final['r0_r12'] == target[:12]+[target[17]]
    assert final['cpsr'] == target_cpsr
    assert final['banks']['svc']['sp'] == FRAME_B+0x4c
    assert final['banks']['svc']['lr'] == target[15]
    assert final['banks']['svc']['spsr'] == target_cpsr
    assert final['banks']['user'] == {'sp':target[13],'lr':target[14]}
    for bank in ('fiq','irq','abt','und'):
        assert final['banks'][bank] == initial['banks'][bank]
    assert final['globals'] == {'current':TASK_B,'next':TASK_B,'disabled':0,
                               'context_mode':target[12],'idle_blocked':idle_blocked}
    assert len(windows) == idle_rounds
    assert len(idle_calls) == (0 if idle_blocked else idle_rounds)
    for event in windows:
        assert event['cpsr'] & 0xff == 0x13 and event['current']==0 and event['disabled']==1
    for event in idle_calls:
        assert event['cpsr'] & 0xff == 0xd3 and event['current']==0 and event['disabled']==1
        assert event['sp_mod8'] == ((stack_a-0x4c)%8 if kind=='direct' else BOOT_STACK%8)
    return {'uc':uc,'state':state,'offset':offset,'initial':initial,'final':final,'trace':trace,
            'frame_a':frame_a,'idle_calls':idle_calls,'windows':windows,'target':target,'start':start,'stack_a':stack_a}


def roundtrip(run):
    uc,state=run['uc'],run['state']; before=run['final']
    write32(uc,state['next'],TASK_A)
    uc.reg_write(A.UC_ARM_REG_CPSR, 0xd3)
    uc.reg_write(A.UC_ARM_REG_LR, ENTRY_B)
    # The actual B task is now an ARM SVC caller; save it and restore A.
    uc.emu_start(run['start'], RETURN_A, count=10_000)
    after=snapshot(uc,state); original=run['initial']
    assert after['pc'] == RETURN_A
    assert after['r0_r12'] == original['r0_r12']
    assert after['cpsr'] == original['cpsr'] & ~0xc0
    assert after['banks']['svc']['sp'] == run['stack_a']
    assert after['banks']['svc']['lr'] == RETURN_A
    assert after['banks']['user'] == original['banks']['user']
    for bank in ('fiq','irq','abt','und'):
        assert after['banks'][bank] == original['banks'][bank]
    expected=before['r0_r12'][:12]+[before['globals']['context_mode'],
                before['banks']['user']['sp'],before['banks']['user']['lr'],ENTRY_B,
                0x13,before['r0_r12'][12],ENTRY_B]
    assert words(bytes(uc.mem_read(FRAME_B,0x4c))) == expected
    assert read32(uc,TASK_B+run['offset']) == FRAME_B
    assert after['globals']['current'] == TASK_A and after['globals']['disabled']==0
    return after


def verify(directory,cpu):
    build=json.loads((directory/'build.json').read_text()); image=(directory/'emulator-fixture.raw').read_bytes()
    for item in build['sources']:
        if sha((BASE/item['path']).read_bytes())!=item['sha256']: raise ValueError('stale build: '+item['path'])
    assert sha(image)==next(x['sha256'] for x in build['files'] if x['name']=='emulator-fixture.raw')
    factory=(BASE/'derived/factory-sequential/text.decompressed').read_bytes(); assert sha(factory)==FACTORY_SHA
    report={'scope':'real_direct_SVC_dispatch_and_first_dispatch_not_IRQ_scheduler_or_hardware',
            'cpu_model':cpu,'unicorn_version':unicorn.__version__,'hardware_validation':False,
            'factory_sha256':sha(factory),'open_fixture_sha256':sha(image),
            'verifier_sha256':sha(Path(__file__).read_bytes()),
            'abi_difference':'open saved_frame offset0 vs factory TCB offset0x70; own globals; caller-selected first stack',
            'assumptions':['normal entry in ARM SVC, valid current task, writable stacks',
                           'fully initialized target frames; factory create-context alone does not initialize all words',
                           'idle publication is synthetic; no actual interrupt/peripheral execution',
                           'no skipped factory/open function; idle2370 executes actual BX LR'], 'cases':[]}
    profiles=[]
    for flags in (0,0xa0000000,0x68000000):
        for masks in (0,0x40,0x80,0xc0):
            profiles.append(('direct',flags|masks|0x13, (flags^0x60000000)|0x13,0,0))
    for cpsr in (0x13,0x33,0x60000013,0xa00000f3):
        profiles.append(('first',0xd3,cpsr,0,0))
    for kind in ('direct','first'):
        for blocked in (0,1): profiles.append((kind,0xd3,0x13,blocked,3))
    # Direct restore into a Thumb SVC target is separate from entry ABI (ARM).
    profiles.append(('direct',0xd3,0x60000033,0,0))
    profiles=[(*profile,0,False) for profile in profiles]
    profiles.extend([('direct',0xd3,0x13,0,0,4,False),
                     ('direct',0xd3,0x13,0,3,4,False),
                     ('first',0xd3,0x13,0,0,0,True)])
    for kind,initial,target,blocked,idles,skew,null_current in profiles:
        common=(cpu,initial,target,kind,blocked,idles)
        f=make_machine(factory,0x2000,False,{},*common,stack_skew=skew,null_initial_current=null_current)
        o=make_machine(image,0x10000000,True,build['symbols'],*common,stack_skew=skew,null_initial_current=null_current,load_segments=build['load_segments'])
        for key in ('final','trace','frame_a','idle_calls','windows'):
            assert f[key]==o[key], 'factory/open mismatch: '+key
        item={'kind':kind,'initial_cpsr':initial,'target_cpsr':target,'idle_blocked':blocked,'idle_rounds':idles,'incoming_stack_mod8':skew,'initial_current_null':null_current,
              'all_task_registers_and_banks_equal':True,'global_write_order_equal':True,
              'saved_frame_equal':True,'final':o['final'],'writes':o['trace'],
              'idle_calls':o['idle_calls'],'unmasked_windows':o['windows']}
        if kind=='direct' and not (target&0x20):
            assert roundtrip(f)==roundtrip(o)
            item['actual_B_to_A_resume_verified']=True
        report['cases'].append(item)
    good=make_machine(factory,0x2000,False,{},cpu,0xd3,0x13,'direct')
    bad=make_machine(image,0x10000000,True,build['symbols'],cpu,0xd3,0x13,'direct',mutate_mask=True,load_segments=build['load_segments'])
    assert good['frame_a']!=bad['frame_a']
    assert words(bad['frame_a'])[16] == 0x53
    report['mutation_control']={'change':'clear only IRQ instead of IRQ+FIQ in saved CPSR',
                                'guest_reached_target':True,'frame_difference_detected':True,'files_modified':False}
    report['status']='all_controlled_dispatch_checks_passed'
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True); parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--cpu-model',choices=['946','926'],default='946'); args=parser.parse_args()
    report=verify(args.build.resolve(),args.cpu_model)
    with args.output.open('x') as stream: json.dump(report,stream,indent=2); stream.write('\n')
    print(json.dumps({'status':report['status'],'cases':len(report['cases']),'cpu_model':args.cpu_model}))
