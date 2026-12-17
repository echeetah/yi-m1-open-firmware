#!/usr/bin/env python3
"""Normalize shared-application outcomes, preserving raw evidence unchanged."""
from pathlib import Path
import argparse,hashlib,json
BASE=Path(__file__).resolve().parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def norm(c):
    f=c['final'];ids={t['pointer']:t['id'] for t in f['tasks']}
    return {'scenario':c['scenario'],'events':c['events'],'wait_results':c['wait_results'],
            'final_count':f['count'],'final_now':f['now'],'task_states':[(t['id'],t['state']) for t in f['tasks']],
            'current':ids[f['current']],'next':ids[f['next']],'abandoned_wait_count':len(c['abandoned_waits'])}
def compare(directory,output):
    pairs=[]
    for cpu in ['946','926']:
        p=directory/f'verified-factory-{cpu}.json';q=directory/f'verified-own-{cpu}.json'
        a=json.loads(p.read_text());b=json.loads(q.read_text())
        assert a['status']=='full_original_sem_block_switch_resume_passed' and b['status']=='full_own_sem_block_switch_resume_passed'
        assert a['verifier_sha256']==b['verifier_sha256']==sha(BASE/'tools/verify_sem_factory_chain.py')
        assert len(a['cases'])==len(b['cases'])==6
        for x,y in zip(a['cases'],b['cases']):
            assert not x['own'] and y['own'] and not y['executed_original_addresses']
            assert norm(x)==norm(y),(cpu,x['scenario'],norm(x),norm(y))
        pairs.append({'cpu':cpu,'factory_proof_sha256':sha(p),'own_proof_sha256':sha(q),'normalized_cases':[norm(x) for x in a['cases']]})
    result={'status':'all_12_shared_application_observable_comparisons_match','hardware_validation':False,'checker_sha256':sha(Path(__file__)),
            'pairs':pairs,'normalization':['addresses and TCB/object layouts','actual return SP compared within each kernel, not between different compiled bodies','internal ABI and initial registers outside observed contract'],
            'metadata_clarification':'The shared raw producer retained a generic original_* scope/factory_identity label in own reports. Own status, case.own=true, own_core binding and empty executed_original_addresses identify the actual own execution; no factory image is loaded in that branch. Raw records are not rewritten.',
            'limits':['six feasible supplied programs per CPU; no all-input ABI equivalence','same body uses explicit ID1 and task packet adapters','no physical controller/timer equivalence']}
    with output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps({'status':result['status'],'compared_programs':12}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--directory',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();compare(a.directory.resolve(),a.output.resolve())
