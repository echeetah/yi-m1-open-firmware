#!/usr/bin/env python3
"""Reproduce full finite exploration with TLC and separately written Python."""
from pathlib import Path
import argparse, gzip, hashlib, json, re, subprocess, tempfile
import explore

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--java',type=Path,required=True);p.add_argument('--tlc-jar',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    src=Path(__file__).resolve().parent;a.output.mkdir(parents=True,exist_ok=True)
    assert sha(a.tlc_jar)=="15d103b7e5617780bcc904c0af12f1ad242e2b345c0301136c5be4588f17edac", "TLC jar identity differs from audited binary"
    cases=[];mutations=[]
    base=(src/'SemWait.cfg').read_text();model=(src/'SemWait.tla').read_text()
    with tempfile.TemporaryDirectory(prefix='yi-m1-sem-tlc-') as td:
        td=Path(td)
        for attrs in range(4):
            for p1,p2 in [(1,1),(1,2),(2,1),(2,2)]:
                name=f'a{attrs}-p{p1}{p2}';cfg=a.output/(name+'.cfg')
                cfg.write_text(base.replace(' Attrs = 0',f' Attrs = {attrs}').replace(' P1 = 1',f' P1 = {p1}').replace(' P2 = 1',f' P2 = {p2}'))
                cmd=[str(a.java),'-XX:+UseParallelGC','-cp',str(a.tlc_jar),'tlc2.TLC','-workers','1','-seed','1','-fp','0','-metadir',str(td/name),'-config',str(cfg.resolve()),str(src/'SemWait.tla')]
                r=subprocess.run(cmd,capture_output=True,text=True);(a.output/(name+'.tlc.txt')).write_text(r.stdout+r.stderr)
                assert r.returncode==0,(name,r.stdout,r.stderr)
                m=re.search(r'(\d+) states generated, (\d+) distinct states found, 0 states left',r.stdout);assert m
                py=explore.explore(attrs,(p1,p2));assert py['counterexample'] is None
                assert (int(m[1]),int(m[2]))==(py['transitions']+1,py['states'])
                (a.output/(name+'.paths.json.gz')).write_bytes(gzip.compress((json.dumps(py,indent=2)+'\n').encode(),mtime=0))
                case={k:v for k,v in py.items() if k!='witnesses'};case.update({'tlc_generated':int(m[1]),'tlc_distinct':int(m[2]),'tlc_returncode':r.returncode,'command':cmd,'paths':name+'.paths.json.gz'})
                cases.append(case);print(json.dumps({k:v for k,v in case.items() if k not in ('command','edge_counts')}),flush=True)
        for mutant,old,new,invariant in [
            ('double_finish','!.finishes[t] = @+1','!.finishes[t] = @+2','ExactlyOnceFinishResume'),
            ('stale_timer','!.timers = Remove(@,t)','!.timers = @','TimerConsistency'),
            ('no_release_rescan','IF Bypass THEN n ELSE Scan(n)','n','ReleaseProgress')]:
            assert old in model
            altered=model.replace('MODULE SemWait ','MODULE SemWaitMutation ').replace(old,new)
            mp=td/'SemWaitMutation.tla';mp.write_text(altered)
            cmd=[str(a.java),'-XX:+UseParallelGC','-cp',str(a.tlc_jar),'tlc2.TLC','-workers','1','-seed','1','-fp','0','-metadir',str(td/mutant),'-config',str((src/'SemWait.cfg').resolve()),str(mp)]
            r=subprocess.run(cmd,capture_output=True,text=True)
            assert r.returncode!=0 and f'Invariant {invariant} is violated' in r.stdout,(mutant,r.stdout,r.stderr)
            (a.output/(mutant+'.tlc.txt')).write_text(r.stdout+r.stderr)
            (a.output/(mutant+'.tla')).write_text(altered)
            py=explore.explore(0,(1,1),mutant);assert py['counterexample'] is not None
            (a.output/(mutant+'.counterexample.json')).write_text(json.dumps(py['counterexample'],indent=2)+'\n')
            mutations.append({'name':mutant,'expected_invariant':invariant,'tlc_returncode':r.returncode,'python_violations':py['counterexample']['violations'],'counterexample_steps':len(py['counterexample']['steps']),'model_sha256':hashlib.sha256(altered.encode()).hexdigest()})
    result={'status':'passed','scope':'finite mathematical model; not original ARM replay or own C proof','constants':{'tasks':2,'maximum':3,'initial_count':0,'signal_budget':4,'clock_bound':3,'requests':[1,2,3],'timeouts':[-1,1,2],'waits_per_task':1},'tlc_jar':{'path':str(a.tlc_jar),'sha256':sha(a.tlc_jar),'origin':'https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar','reported_version':re.search(r'TLC2 Version[^\n]+',(a.output/'a0-p11.tlc.txt').read_text())[0]},'java_version':subprocess.run([str(a.java),'-version'],capture_output=True,text=True).stderr,'sources':{p.name:sha(p) for p in [src/'SemWait.tla',src/'SemWait.cfg',src/'explore.py',Path(__file__)]},'cases':cases,'mutations':mutations,'total_states':sum(c['states'] for c in cases),'total_transitions':sum(c['transitions'] for c in cases),'hardware_validation':False}
    (a.output/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('status','total_states','total_transitions','mutations')}))
if __name__=='__main__':main()
