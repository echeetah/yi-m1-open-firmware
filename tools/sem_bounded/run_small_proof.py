#!/usr/bin/env python3
"""One low-duty CBMC process with CPU/wall/RSS guards; never parallelizes.

RSS enforcement is sampled, not an OS hard memory quota. A stopped/killed proof
has no formal conclusion. The larger interrupted proofs are not restarted.
"""
from pathlib import Path
import argparse,hashlib,json,os,resource,signal,subprocess,time
BASE=Path(__file__).resolve().parents[2]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(kind,executable,out):
    out.mkdir(parents=True,exist_ok=False)
    sources=[BASE/'firmware/src/timer.c'] if kind=='relative' else [BASE/'firmware/src'/f'{n}.c' for n in ['ipc','timer','task_core','heap','ready_queue','task_context']]
    harness=Path(__file__).with_name('relative_harness.c' if kind=='relative' else 'arithmetic_harness.c')
    command=[str(executable),str(harness),*map(str,sources),'-I',str(BASE/'firmware/include'),'--arch','arm','--32','--drop-unused-functions','--slice-formula','--unwind','3','--unwinding-assertions','--bounds-check','--pointer-check','--div-by-zero-check','--signed-overflow-check','--pointer-overflow-check','--json-ui']
    files=[harness,*sources,*sorted((BASE/'firmware/include').glob('*.h'))]
    metadata={'kind':kind,'command':command,'tool_sha256':sha(executable),'sources':[{'path':str(p.relative_to(BASE)),'sha256':sha(p)} for p in files],
              'limits':{'wall_seconds':30,'CPU_soft_seconds':4,'CPU_hard_seconds':5,'sampled_RSS_KiB':163840,'run_slice_seconds':0.04,'stop_slice_seconds':0.16,'nice':19},'status':'running'}
    (out/'run.json').write_text(json.dumps(metadata,indent=2)+'\n')
    def lower_priority():
        os.nice(19);resource.setrlimit(resource.RLIMIT_CPU,(4,5))
    start=time.monotonic();peak=0;reason=None
    with (out/'result.json').open('w') as stdout,(out/'stderr.txt').open('w') as stderr:
        child=subprocess.Popen(command,stdout=stdout,stderr=stderr,start_new_session=True,preexec_fn=lower_priority)
        metadata['pid']=child.pid
        try:
            while child.poll() is None:
                time.sleep(0.04)
                if child.poll() is not None:break
                os.killpg(child.pid,signal.SIGSTOP)
                measured=subprocess.run(['/bin/ps','-o','rss=','-p',str(child.pid)],capture_output=True,text=True)
                if measured.returncode==0 and measured.stdout.strip():peak=max(peak,int(measured.stdout.strip()))
                else:reason='RSS observation unavailable';break
                if peak>163840:reason='RSS guard reached';break
                if time.monotonic()-start>30:reason='wall guard reached';break
                time.sleep(0.16);os.killpg(child.pid,signal.SIGCONT)
            if reason:
                os.killpg(child.pid,signal.SIGTERM);os.killpg(child.pid,signal.SIGCONT)
            try:code=child.wait(timeout=2)
            except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);code=child.wait()
        finally:
            if child.poll() is None:
                os.killpg(child.pid,signal.SIGKILL);child.wait()
    metadata.update(exit_code=code,elapsed_seconds=time.monotonic()-start,peak_sampled_RSS_KiB=peak,stop_reason=reason,status='complete' if code==0 and reason is None else 'stopped_no_formal_conclusion')
    if code==0:
        payload=json.loads((out/'result.json').read_text())
        assertions=[p for item in payload for p in item.get('result',[])]
        status=[x.get('cProverStatus') for x in payload if 'cProverStatus' in x]
        assert status==['success'] and assertions and all(x['status']=='SUCCESS' for x in assertions),(status,assertions)
        metadata['checked_properties']=len(assertions);metadata['verification_successful']=True
    (out/'run.json').write_text(json.dumps(metadata,indent=2)+'\n');print(json.dumps({k:metadata[k] for k in ['kind','status','exit_code','elapsed_seconds','peak_sampled_RSS_KiB','stop_reason']}))
    return code
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kind',choices=['relative','arithmetic'],required=True);p.add_argument('--cbmc',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    raise SystemExit(run(a.kind,a.cbmc.resolve(),a.output.resolve()))
