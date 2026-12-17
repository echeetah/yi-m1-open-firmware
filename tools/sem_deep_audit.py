#!/usr/bin/env python3
"""Completion audit for the declared offline semaphore goal; no computation runs."""
from pathlib import Path
import argparse,gzip,hashlib,json,re
BASE=Path(__file__).resolve().parents[1];ROOT=BASE.parent;E=BASE/'evidence/sem-deep'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def local(value):
    p=Path(value)
    if p.exists():return p
    if 'open-firmware' in p.parts:return BASE.joinpath(*p.parts[p.parts.index('open-firmware')+1:])
    return p
def audit(output):
    checks=[]
    def match(p,digest):
        p=local(p);assert sha(p)==digest,str(p);checks.append(str(p))
    def build(directory):
        d=read(directory/'build.json')
        for x in d['sources']:match(BASE/x['path'],x['sha256'])
        for x in d['files']:match(directory/x['name'],x['sha256'])
        return d
    match(ROOT/'research/YI-M1-firmware-3.2-int.zip','52e3b0cb6ec5dccb851ab48675ba5bc813c6799631c18a84d8546ef86a422c87')
    match(ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin','360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2')
    for n,digest in {'text':'d4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65','rodata':'128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea','data':'0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4'}.items():match(BASE/f'derived/factory-sequential/{n}.decompressed',digest)
    fb=build(E/'application-factory-verified');ob=build(E/'application-own-verified');core=local(ob['own_core']);build(core);match(core/'build.json',ob['own_core_build_sha256'])
    program_count=0
    for cpu in ['946','926']:
        for kind in ['factory','own']:
            p=read(E/f'verified-{kind}-{cpu}.json');assert len(p['cases'])==6 and not p['hardware_validation']
            assert p['status']==f'full_{"original" if kind=="factory" else "own"}_sem_block_switch_resume_passed'
            match(BASE/'tools/verify_sem_factory_chain.py',p['verifier_sha256'])
            match(E/f'application-{kind}-verified/application.elf',p['fixture_sha256']);match(E/f'application-{kind}-verified/build.json',p['build_sha256'])
            for c in p['cases']:
                match(c['trace_gzip'],c['trace_sha256']);assert c['guards_preserved'] and not c['original_routines_skipped_or_patched']
                assert len(c['abandoned_waits'])==int(c['scenario']==3)
            program_count+=6
        d=read(E/f'contract-final-{cpu}/contract.json');assert len(d['cases'])==6 and d['reference_mutation_control']['rejected']
        match(BASE/'tools/sem_trace_contract.py',d['checker_sha256']);match(BASE/'tools/sem_model/explore.py',d['model_source_sha256']);match(E/f'verified-factory-{cpu}.json',d['proof_sha256'])
        assert d['critical_writes_checked']>1000 and d['masked_timer_body_rows']>200
        for pc in range(0x4e3c,0x4e6c,4):
            path=E/f'single-probes/{cpu}-{pc:x}/result.json';p=read(path);c=p['case'];assert p['probe_PC']==pc and not p['hardware_validation']
            assert p['status']=='reached_original_partial_save_IRQ_return_preserved' and c['IRQ_probe']['before']==c['IRQ_probe']['after']
            match(BASE/'tools/verify_sem_probe.py',p['producer_sha256']);match(BASE/'tools/verify_sem_factory_chain.py',p['shared_verifier_sha256']);match(E/'application-factory-verified/application.elf',p['fixture_sha256']);match(c['trace_gzip'],c['trace_sha256'])
    paired=read(E/'shared-comparison.json');assert paired['status']=='all_12_shared_application_observable_comparisons_match';match(BASE/'tools/sem_compare_chain.py',paired['checker_sha256'])
    model=read(E/'model/verification.json');assert model['status']=='passed' and model['total_states']==439056 and model['total_transitions']==1171608 and len(model['cases'])==16
    for name,digest in model['sources'].items():match(BASE/'tools/sem_model'/name,digest)
    assert len(model['mutations'])==3 and all(x['tlc_returncode']==12 and x['python_violations'] for x in model['mutations'])
    native=read(E/'bounded/native5-final-controls/run.json');assert native['final_integrity_checked'] and native['sanitizers']
    for name,digest in native['source_sha256'].items():match(name,digest)
    original=native['results'][0];assert original['name']=='original' and original['exit_code']==0
    counts=json.loads(original['stdout']);assert counts['scenarios']==3359232 and counts['assertions']==946465922
    assert all(x['exit_code']!=0 for x in native['results'][1:]) and len(native['results'])==4
    for name in ['small-relative-guarded','small-arithmetic-guarded']:
        d=read(E/f'bounded/{name}/run.json');assert d['status']=='complete' and d['exit_code']==0 and d['verification_successful']
        for x in d['sources']:match(BASE/x['path'],x['sha256'])
        result=read(E/f'bounded/{name}/result.json');assert [x['cProverStatus'] for x in result if 'cProverStatus'in x]==['success']
        props=[p for x in result for p in x.get('result',[])];assert props and all(x['status']=='SUCCESS' for x in props)
        assert '--unwinding-assertions'in d['command'] and '--partial-loops'not in d['command']
    for name in ['arm32-canonical-bound3-correct-unwind','timer-arm32-bound5-unsandboxed']:
        d=read(E/f'bounded/{name}/run.json');assert d.get('exit_code')!=0,'interrupted large proof must not appear successful'
    # Scope assertions are inspected from source as well as result flags.
    source=(BASE/'tools/verify_sem_factory_chain.py').read_text();assert 'u.mem_write(0x2000,blobs' in source and 'probe_after==probe_before'in source
    assert 'if not own:'in source and 'if own:'in source
    docs=['SEM_DEEP_VERIFICATION_RU.md','SEM_INPUT_PROVENANCE_RU.md','SEM_MODEL_CHECK_RU.md','SEM_BOUNDED_VERIFICATION_RU.md','SEM_TIMER_BINDING_ERRATA_RU.md']
    links=[]
    for name in docs:
        doc=BASE/'research'/name
        for link in re.findall(r'\]\(([^)]+)\)',doc.read_text()):
            if '://'in link or link.startswith('#'):continue
            target=(doc.parent/re.sub(r':\d+$','',link.split('#')[0])).resolve();assert target.exists(),(doc,link);links.append(str(target))
    evidence_map=[
        ['inputs/provenance.json','inputs/timer-binding-errata/provenance-anchors/provenance.json'],
        ['inputs/provenance.json','contract-final-946/contract.json','contract-final-926/contract.json'],
        ['inputs/provenance.json'],
        ['verified-factory-946.json','verified-factory-926.json'],
        ['verified-factory-946.json','verified-factory-926.json'],
        ['contract-final-946/contract.json','contract-final-926/contract.json','single-probes/'],
        ['model/verification.json'],
        ['shared-comparison.json','verified-factory-946.json'],
        ['shared-comparison.json','verified-factory-926.json'],
        ['model/verification.json','bounded/native5-final-controls/run.json','contract-final-946/contract.json'],
        ['verified-factory-946.json','verified-own-946.json','bounded/native5-final-controls/run.json'],
        ['shared-comparison.json','bounded/native5-final-controls/run.json','bounded/small-relative-guarded/run.json','bounded/small-arithmetic-guarded/run.json'],
        ['../../research/SEM_DEEP_VERIFICATION_RU.md'],
        ['REPRODUCE.md','package-manifest.json'],
        ['../../research/SEM_DEEP_VERIFICATION_RU.md'],
        ['../../research/SEM_DEEP_VERIFICATION_RU.md']]
    requirements=read(E/'inputs/requirements.json')['requirements'];assert len(requirements)==len(evidence_map)
    rows=[{'requirement':r['requirement'],'status':'proved_in_declared_offline_scope','evidence':paths} for r,paths in zip(requirements,evidence_map)]
    # Package existence/integrity is an explicit final gate.
    package=read(E/'package-manifest.json')
    for item in package['files']:match(ROOT/item['path'],item['sha256'])
    match(local(package['archive_path']),package['archive_sha256'])
    assert (E/'REPRODUCE.md').exists() and package['archive_verified_by_streaming_member_hashes']
    rows[2]['limitation']='hardware decode equivalence absent and explicitly preserved'
    rows[5]['limitation']='24 reached save-window empty-pending IRQ probes; not arbitrary FIQ or every external handler'
    rows[6]['limitation']='finite model bounds; nondeterministic Resume overapproximates concrete scheduling'
    rows[11]['limitation']='native complete finite actual-C domain; completed CBMC covers only two local symbolic subproperties; large full-chain CBMC remains interrupted'
    result={'status':'offline_goal_requirements_verified','scope':'declared timed-semaphore chain only, conditional decoded image, no hardware equivalence claim','source_and_artifact_hash_checks':len(checks),'document_links_checked':len(links),'shared_application_programs':program_count,'IRQ_probe_cases':24,'normalized_comparisons':12,'finite_model_states':439056,'finite_model_transitions':1171608,'native_C_sequences':counts['scenarios'],'completed_small_CBMC_proofs':2,'full_chain_CBMC_proof':False,'hardware_validation':False,'requirements':rows,'errors':[]}
    with output.open('w') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps({k:result[k] for k in ['status','source_and_artifact_hash_checks','shared_application_programs','IRQ_probe_cases','completed_small_CBMC_proofs']}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args();audit(a.output.resolve())
