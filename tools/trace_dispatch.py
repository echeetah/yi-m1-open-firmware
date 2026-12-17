#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact dispatcher anchors + mathematical save/restore oracle, never firmware execution."""
from pathlib import Path
import argparse
import hashlib
import json
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone.arm import ARM_OP_MEM, ARM_REG_PC

ROOT = Path(__file__).resolve().parents[1]
OUT = None
TEXT = None
SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
BLOB = None
GLOBALS = {'dispatch_disabled':0xc15bc20c,'current_task':0xc15bc210,'scheduled_task':0xc15bc200,
           'context_mode':0xc15cb6d8,'idle_disable':0xc1557b44,'independent_nest':0xc14de434}
RANGES = [('dispatcher',0x4df4,0x4ec4),('boundary_next_entry',0x4ec4,0x4edc),
          ('idle_stub',0x2370,0x2374),('one_critical_exit_gate',0x2fa4,0x2fe8),
          ('interrupt_return_gate',0x4fa8,0x4ffc),('mask_helpers',0x5384,0x53ac)]
ANCHORS = {0x4df4:'d8d29fe5',0x4e10:'13f021e3',0x4e18:'00502de9',0x4e1c:'00c00fe1',
           0x4e20:'c0c0cce3',0x4e24:'00102de9',0x4e28:'00402de9',0x4e38:'13f021e3',
           0x4e44:'3cd04de2',0x4e48:'ff7fcde8',0x4e58:'70d088e5',0x4e5c:'000084e5',
           0x4e68:'d3f021e3',0x4e80:'3af5ff0b',0x4e84:'13f021e3',0x4e8c:'008084e5',
           0x4e90:'70d098e5',0x4e9c:'00e08ce5',0x4ea0:'ff7fdde8',0x4ea4:'0000a0e1',0x4ea8:'3cd08de2',
           0x4eb0:'00c08ee5',0x4eb4:'0040bde8',0x4eb8:'0010bde8',0x4ebc:'0cf06fe1',
           0x4ec0:'0090fde8',0x2370:'1eff2fe1',0x2fdc:'8d07000b',0x4fe8:'8fffff1a'}


def direct_save(entry):
    """SVC ARM BL entry only; all 19 normal-switch frame words are defined."""
    assert entry['cpsr'] & 0x3f == 0x13, 'direct entry must already be SVC ARM'
    assert entry['svc_sp'] % 4 == 0, 'word-aligned accessible SVC stack required'
    frame = list(entry['r0_r11']) + [entry['context_mode'],entry['user_sp'],entry['user_lr'],
             entry['svc_lr'],entry['cpsr'] & ~0xc0,entry['r12'],entry['svc_lr']]
    assert len(frame)==19
    return {'base':entry['svc_sp']-76,'words':frame,
            'bytes':b''.join(word.to_bytes(4,'little') for word in frame).hex(),
            'frame_sp_mod8':(entry['svc_sp']-76)%8}


def restore(frame, banks):
    """Exception-return layout model, deliberately separate from instruction replay.
    Only SVC bank is used while restoring. Other exception banks are copied intact.
    A switch to FIQ reveals untouched FIQ r8..r14; it is not a complete FIQ context.
    """
    words=frame['words'];assert len(words)==19
    state={'r0_r7':words[:8],'shared_r8_r11':words[8:12],'shared_r12':words[17],
           'user_sp':words[13],'user_lr':words[14],'svc_sp':frame['base']+76,
           'svc_lr':words[15],'spsr_svc':words[16],'cpsr':words[16],'pc':words[18],
           'global_context_mode':words[12],
           'fiq_r8_r14':list(banks['fiq_r8_r14']),
           'irq_sp_lr':list(banks['irq_sp_lr']),'abt_sp_lr':list(banks['abt_sp_lr']),
           'und_sp_lr':list(banks['und_sp_lr']),
           'spsr_fiq':banks['spsr_fiq'],'spsr_irq':banks['spsr_irq'],
           'spsr_abt':banks['spsr_abt'],'spsr_und':banks['spsr_und']}
    mode=words[16]&31
    if mode==0x13:
        state['active_r8_r14']=words[8:12]+[words[17],state['svc_sp'],state['svc_lr']]
        state['task_support']='observed task mode SVC; T may be ARM or Thumb'
    elif mode in (0x10,0x1f):
        state['active_r8_r14']=words[8:12]+[words[17],words[13],words[14]]
        state['task_support']='architectural bank illustration only; vendor tasks not established in this mode'
    elif mode==0x11:
        state['active_r8_r14']=list(banks['fiq_r8_r14'])
        state['task_support']='unsupported complete FIQ task context: FIQ bank never saved/restored by this path'
    else:
        state['task_support']='unsupported return mode; no complete active-bank model'
    return state


def critical_gate(old_cpsr,current,scheduled,nest,disabled):
    return (old_cpsr&0xc0)==0 and current!=scheduled and nest<=0 and disabled==0


def irq_return_gate(saved_cpsr,current,scheduled,nest,disabled):
    return nest==0 and disabled==0 and (saved_cpsr&0xc0)==0 and current!=scheduled


def model_vectors():
    banks={'fiq_r8_r14':[0xf1000000+i for i in range(7)],'irq_sp_lr':[0x12001000,0x12002000],
           'abt_sp_lr':[0x17001000,0x17002000],'und_sp_lr':[0x1b001000,0x1b002000],
           'spsr_fiq':0xf1111111,'spsr_irq':0xf2222222,'spsr_abt':0xf3333333,'spsr_und':0xf4444444}
    vectors=[]
    for flags in (0,0x10000000,0x60000000,0xf0000000):
        for masks in (0,0x40,0x80,0xc0):
            for sp in (0x20010000,0x20010004):
                entry={'r0_r11':[0xa0000000+i*0x101 for i in range(12)],'r12':0x12121212,
                       'svc_sp':sp,'svc_lr':0x2000abcd & ~3,'user_sp':0x10002000,'user_lr':0x10003000,
                       'cpsr':flags|masks|0x13,'context_mode':0xabcd0123}
                frame=direct_save(entry);result=restore(frame,banks)
                assert result['r0_r7']==entry['r0_r11'][:8]
                assert result['shared_r8_r11']==entry['r0_r11'][8:]
                assert result['shared_r12']==entry['r12']
                assert result['svc_sp']==sp and result['svc_lr']==entry['svc_lr'] and result['pc']==entry['svc_lr']
                assert result['cpsr']==entry['cpsr']&~0xc0 and result['global_context_mode']==entry['context_mode']
                assert result['fiq_r8_r14']==banks['fiq_r8_r14']
                vectors.append({'kind':'normal_save_restore','entry':entry,'frame':frame,'restored':result})
    base={'base':0x20010000-76,'words':[0x77000000+i for i in range(19)]}
    for mode in (0x13,0x33,0x10,0x1f,0x11):
        words=list(base['words']);words[16]=mode;words[18]=0x52f0
        frame={'base':base['base'],'words':words}
        result=restore(frame,banks)
        assert result['spsr_svc']==mode and result['svc_sp']==0x20010000
        vectors.append({'kind':'return_bank_edge','frame':frame,'restored':result})
    rejected=[]
    for mode in (0x10,0x11,0x12,0x17,0x1b,0x1f,0x33):
        entry=dict(vectors[0]['entry']);entry['cpsr']=mode
        try: direct_save(entry)
        except AssertionError: rejected.append(mode)
        else: raise AssertionError('unsupported direct-entry mode accepted')
    gates=[]
    for old in (0x13,0x53,0x93,0xd3):
        for same in (False,True):
            for nest in (-1,0,1):
                for disabled in (0,1,2):
                    critical=critical_gate(old,0x100,0x100 if same else 0x200,nest,disabled)
                    irq=irq_return_gate(old,0x100,0x100 if same else 0x200,nest,disabled)
                    assert not critical or (old==0x13 and not same and nest<=0 and disabled==0)
                    assert not irq or (old==0x13 and not same and nest==0 and disabled==0)
                    gates.append({'saved_cpsr':old,'same_task':same,'independent_nest':nest,
                                  'disabled':disabled,'critical_exit':critical,'irq_return':irq})
    return {'source_execution':False,'independent_math_oracle':True,'normal_and_bank_vectors':vectors,
            'gating_vectors':gates,'unsupported_direct_modes_rejected':rejected,
            'notes':['normal save defines all 19 words; initial frame only seeds five words',
                     'same-task direct switch is mechanically possible; external gate usually prevents it',
                     'no hardware/emulator replay is claimed by this oracle']}


def main():
    global OUT, TEXT, BLOB
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--text', type=Path, required=True, help='explicit exact decoded .text')
    parser.add_argument('--output', type=Path, required=True, help='new output directory')
    args = parser.parse_args()
    TEXT = args.text.resolve()
    BLOB = TEXT.read_bytes()
    if hashlib.sha256(BLOB).hexdigest() != SHA:
        raise ValueError('decoded text identity differs from reviewed input')
    OUT = args.output.resolve()
    OUT.mkdir(parents=True, exist_ok=False)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_ARM);decoder.detail=True
    instructions=[];lines=[];literals={}
    for label,start,end in RANGES:
        lines.append(f'[{label}] VMA 0x{start:x}..0x{end:x}')
        for ins in decoder.disasm(BLOB[start-0x2000:end-0x2000],start):
            if ins.address in ANCHORS: assert ins.bytes.hex()==ANCHORS[ins.address]
            record={'vma':ins.address,'file_offset':ins.address-0x2000,'bytes':ins.bytes.hex(),
                    'instruction':f'{ins.mnemonic} {ins.op_str}','range':label}
            lines.append(f'{ins.address:08x} file+{ins.address-0x2000:08x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}')
            for op in ins.operands:
                if op.type==ARM_OP_MEM and op.mem.base==ARM_REG_PC:
                    address=ins.address+8+op.mem.disp;raw=BLOB[address-0x2000:address-0x2000+4]
                    literal={'vma':address,'file_offset':address-0x2000,'bytes':raw.hex(),'value':int.from_bytes(raw,'little')}
                    record['literal']=literal;literals[address]=literal
                    lines.append(f'  literal {address:08x} file+{address-0x2000:08x} {raw.hex()} value={literal["value"]:08x}')
            instructions.append(record)
    for address,raw in ANCHORS.items(): assert BLOB[address-0x2000:address-0x2000+4].hex()==raw
    # Capstone prints an APSR alias, but raw ARMv5 MRS R=0 targets CPSR, R=1 SPSR.
    assert int.from_bytes(BLOB[0x2e1c:0x2e20],'little') & (1<<22)==0
    models=model_vectors()
    contract={'source_path':str(TEXT),'source_sha256':SHA,'source_bytes':len(BLOB),
              'decoder_model':'sequential-zero-ring-v1; hardware equivalence unverified',
              'text_base':0x2000,'frame_bytes':76,'normal_frame_offsets':{
                  'r0_r11':[0,44],'context_mode':48,'user_sp':52,'user_lr':56,'svc_lr':60,'cpsr':64,'r12':68,'pc':72},
              'globals':GLOBALS,'literals':list(literals.values()),'ranges':RANGES,
              'direct_entry_preconditions':['privileged SVC ARM','valid current TCB','valid writable 76-byte SVC stack',
                                          'interrupt handlers obey register/stack transparency'],
              'saved_cpsr':'incoming_CPSR & ~0xc0; direct switch never promises retention of incoming I/F masks',
              'idle_hook':{'target':0x2370,'bytes':'1eff2fe1','meaning':'BX LR no-op stub; no WFI evidence'},
              'boundaries':['4ec0 is final exception-return; 4ec4/4ecc are separate following entries',
                            'eligibility gating external to 4e18, only two selected gates audited',
                            'other exception banks unchanged in uninterrupted direct path; SPSR_svc overwritten',
                            'FIQ-specific r8..r14 are not a supported saved task context'],
              'counts':{'instructions':len(instructions),'literals':len(literals),'math_vectors':len(models['normal_and_bank_vectors']),
                        'gating_vectors':len(models['gating_vectors'])},
              'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    (OUT/'disassembly.txt').write_text('\n'.join(lines)+'\n')
    for filename,value in [('instructions.json',instructions),('contract.json',contract),('model_vectors.json',models)]:
        (OUT/filename).write_text(json.dumps(value,indent=2)+'\n')
    print(f'PASS: {len(instructions)} instructions, {len(literals)} literals, {len(models["normal_and_bank_vectors"])} mathematical frame/bank vectors, {len(models["gating_vectors"])} gating vectors')

if __name__=='__main__':main()
