#!/usr/bin/env python3
"""Relate original instruction/write journals to finite atomic semaphore model.

Consumes existing traces only, never re-explores the large graph. The relation
projects away post-return exit, controller task, physical layout and restart of
an already terminated incarnation. Internal masked transient states are kept
in the journal but compared only at declared commit boundaries.
"""
from pathlib import Path
import argparse,collections,gzip,hashlib,json,sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM,CS_MODE_THUMB
BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/'tools/sem_model'))
import explore as model
TASK=0xc15bc324;SEM=0xc15d1e6c;HEAD=0xc15ca5bc;NOW=0xc15ca5b4;CURRENT=0xc15bc210
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def local_path(value):
    p=Path(value)
    if p.exists():return p
    if 'open-firmware' in p.parts:return BASE.joinpath(*p.parts[p.parts.index('open-firmware')+1:])
    return p
def analyze(case,mutant=''):
    path=local_path(case['trace_gzip']);assert sha(path)==case['trace_sha256']
    with gzip.open(path,'rt') as f:journal=json.load(f)
    memory={};state=model.State(0,(1,2));steps=[];masked=0;saved={};preserved=0;state_edges=[]
    wait_args={c['current']:(c['args'][1],c['args'][2] if c['args'][2]<0x80000000 else c['args'][2]-(1<<32)) for c in case['calls'] if c['name']=='wait'}
    signals=iter(c['args'][1] for c in case['calls'] if c['name']=='signal')
    resumes={(c['return_PC'],c['current']):c for c in case['returns'] if c['name']=='wait'}
    groups=collections.defaultdict(list)
    for w in journal['writes']:groups[w['step']].append(w)
    def r(address,size=4):return sum(memory.get(address+n,0)<<(8*n) for n in range(size))
    def queue(head,offset):
        result=[];node=r(head);seen=set()
        while node!=head:
            assert node and node not in seen and len(result)<2,{'bad_queue':hex(head),'node':hex(node)}
            seen.add(node);index=(node-TASK-offset)//0x74
            assert node==TASK+index*0x74+offset and index in [0,1]
            result.append(index);node=r(node)
        return tuple(result)
    def projection():
        live=r(SEM+8)!=0
        return {'live':live,'count':r(SEM+0x14),'now':r(NOW,8),'queue':queue(SEM,0) if live else (), 'timers':queue(HEAD,0x4c),
                'task_states':[r(TASK+n*0x74+0x23,1) for n in range(2)]}
    def match_projection(pc):
        actual=projection();expected={'live':state.live,'count':state.count,'now':state.now,'queue':state.queue,'timers':state.timers}
        assert {k:actual[k] for k in expected}==expected,{'PC':hex(pc),'actual':actual,'model':model.dump(state)}
        for i,phase in enumerate(state.phase):
            allowed={'Idle':[1],'Wait':[2],'Ready':[1],'Returned':[1,8],'Dead':[8]}[phase]
            assert actual['task_states'][i] in allowed,{'PC':hex(pc),'task':i,'phase':phase,'state':actual['task_states'][i]}
        assert not model.violations(state),(pc,model.violations(state))
        return actual
    def apply(event,pc,index):
        nonlocal state
        choices=[n for label,n in model.edges(state,mutant) if label==event]
        assert len(choices)==1,{'unavailable_model_edge':event,'model':model.dump(state),'PC':hex(pc)}
        state=choices[0]
        if event==('Tick',):
            while state.drain:
                edges=list(model.edges(state,mutant));assert len(edges)==1
                state=edges[0][1]
        actual=match_projection(pc)
        steps.append({'boundary_step':index,'PC':pc,'event':event,'model':model.dump(state),'actual':actual})
    for index,row in enumerate(journal['instructions']):
        pc=row['PC'];current=row['current']
        if not row.get('stopped_before_instruction'):
            if pc==0x3fe0:
                t=(current-TASK)//0x74;request,timeout=wait_args[current];apply(('Wait',t,request,timeout),pc,index)
            elif pc==0x198e24:apply(('Signal',next(signals)),pc,index)
            elif pc==0x424c:apply(('Tick',),pc,index)
            elif pc==0x198d18:apply(('Delete',),pc,index)
            elif pc==0x3498:apply(('Terminate',0),pc,index)
            elif (pc,current) in resumes:
                returned=resumes[(pc,current)];t=(current-TASK)//0x74
                assert returned['result']=={'Success':0,'Timeout':-50,'Deleted':-51}[state.outcome[t]]
                apply(('Resume',t),pc,index);saved.pop(t,None)
        for w in groups[index]:
            address=w['address'];size=w['bytes'];value=w['value'];old=bytes.fromhex(w['old'])
            assert all(address+k not in memory or memory[address+k]==byte for k,byte in enumerate(old)),{'old_byte_mismatch':w}
            for k,byte in enumerate(old):memory.setdefault(address+k,byte)
            critical=(SEM<=address<SEM+0x1c or 0xc15bc214<=address<0xc15bc320 or HEAD<=address<HEAD+8 or NOW<=address<NOW+8 or
                      any(t<=address<t+8 or address==t+0x23 or t+0x4c<=address<t+0x64 for t in [TASK,TASK+0x74]))
            if critical:
                assert w['CPSR']&0xc0==0xc0,{'unmasked_shared_mutation':w};masked+=1
            for t,frame in saved.items():
                assert not (address<frame+76 and frame<address+size),{'saved_continuation_modified_before_resume':t,'write':w}
            if address in [TASK+0x23,TASK+0x74+0x23] and size==1:
                t=(address-TASK-0x23)//0x74
                state_edges.append({'task':t,'old':old[0],'new':value,'PC':pc,'step':index})
                if old[0]==2 and value==8:saved.pop(t,None)
            for k in range(size):memory[address+k]=(value>>(8*k))&255
            if address in [TASK+0x70,TASK+0x74+0x70] and pc==0x4e58:
                t=(address-TASK-0x70)//0x74
                if r(TASK+t*0x74+0x23,1)==2:
                    saved[t]=value;preserved+=1
    assert not saved,{'unresolved_frames':saved}
    assert sum(e['old']==2 and e['new']==1 for e in state_edges)==(1 if case['scenario']==3 else 2)
    assert sum(e['old']==2 and e['new']==8 for e in state_edges)==(1 if case['scenario']==3 else 0)
    return {'scenario':case['scenario'],'atomic_model_steps':steps,'critical_memory_writes_masked':masked,'paused_frames_preserved_until_resume_or_termination':preserved,
            'task_state_transitions':state_edges,'final_model':model.dump(state),'trace_sha256':case['trace_sha256']}
def verify(proof_path,out):
    proof=json.loads(proof_path.read_text());assert proof['status']=='full_original_sem_block_switch_resume_passed'
    results=[analyze(c) for c in proof['cases']]
    try:analyze(next(c for c in proof['cases'] if c['scenario']==3),'no_release_rescan')
    except AssertionError as error:negative={'mutant':'no_release_rescan','rejected':True,'counterexample':str(error)}
    else:raise AssertionError('reference mutation was accepted')
    image=(BASE/'derived/factory-sequential/text.decompressed').read_bytes();image_sha=hashlib.sha256(image).hexdigest();decoders={False:Cs(CS_ARCH_ARM,CS_MODE_ARM),True:Cs(CS_ARCH_ARM,CS_MODE_THUMB)};seen={}
    legal=collections.Counter();masked=collections.Counter();tick_rows=0
    for case in proof['cases']:
        with gzip.open(local_path(case['trace_gzip']),'rt') as f:j=json.load(f)
        for row in j['instructions']:
            pc=row['PC']
            if row.get('stopped_before_instruction') or not 0x2000<=pc<0x2000+len(image):continue
            thumb=bool(row['CPSR']&0x20);key=(pc,thumb)
            if key not in seen:
                size=2 if thumb else 4;ins=next(decoders[thumb].disasm(image[pc-0x2000:pc-0x2000+size],pc),None)
                assert ins is not None
                seen[key]={'VMA':pc,'decoded_offset':pc-0x2000,'mode':'Thumb' if thumb else 'ARM','bytes':ins.bytes.hex(),'mnemonic':ins.mnemonic,'operands':ins.op_str,'source_section_sha256':image_sha}
            if 0x3cf0<=pc<0x4074 or 0x41c8<=pc<0x4294 or 0x4df4<=pc<0x4ec4 or 0x198cb8<=pc<0x19907c or 0x3224<=pc<0x34e0:
                (legal if row['CPSR']&0x80==0 else masked)[pc]+=1
            if 0x41d0<=pc<0x4294:
                assert row['CPSR']&0xc0==0xc0 and row['depth']>=1;tick_rows+=1
    out.mkdir(parents=True,exist_ok=False)
    result={'status':'original_traces_refine_declared_atomic_model_at_selected_boundaries','CPU':proof['cpu'],'hardware_validation':False,'proof_sha256':sha(proof_path),'model_source_sha256':sha(BASE/'tools/sem_model/explore.py'),'checker_sha256':sha(Path(__file__)),
            'semantic_boundaries':{'0x3fe0':'blocked wait registration complete','0x198e24':'signal accepted credit and all grants committed before dispatch','0x424c':'tick due-event drain complete','0x198d18':'delete wait-drain and object invalidation complete','0x3498':'termination cleanup and dormant frame complete','caller return_PC':'actual wait return and preserved SP'},
            'cases':results,'reference_mutation_control':negative,'critical_writes_checked':sum(c['critical_memory_writes_masked'] for c in results),'masked_timer_body_rows':tick_rows,
            'reachable_IRQ_unmasked_boundaries':sorted(legal),'reachable_IRQ_masked_boundaries':sorted(masked),'executed_instruction_identities':list(seen.values()),
            'limits':['Only six supplied applications, attrs0 priorities1/2 requests2/1 timeout1/forever; broader model explored separately','TLC Resume overapproximates scheduling; these concrete paths demonstrate selected priority-feasible cases','Critical-section writes verified masked; unmasked dispatch save needs separate IRQ probes','Projection permits exit after Resume and ignores restart of terminated incarnation when it performs no further semaphore wait','No actual hardware delivery, clock measurement, decode oracle, arbitrary FIQ handlers or general memory-safety proof']}
    (out/'contract.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:result[k] for k in ['status','CPU','critical_writes_checked','masked_timer_body_rows']}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--proof',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();verify(a.proof.resolve(),a.output.resolve())
