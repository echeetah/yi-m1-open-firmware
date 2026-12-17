#!/usr/bin/env python3
"""Run one proof process at low duty, with CPU/wall and sampled RSS stops.

RSS is sampled for this direct process, not a hard quota or a descendants sum.
Use only single-process verifiers. No parallel work or automatic retries.
"""
from pathlib import Path
import argparse,json,os,resource,signal,subprocess,time,sys,hashlib
def run(command,output,memory_mib,cpu_seconds,wall_seconds):
    output.mkdir(parents=True,exist_ok=False)
    meta={'command':command,'guard_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'limits':{'nice':19,'duty':0.2,'RSS_MiB_sampled':memory_mib,'CPU_soft_seconds':cpu_seconds,'CPU_hard_seconds':cpu_seconds+1,'wall_seconds':wall_seconds},'status':'running'}
    (output/'run.json').write_text(json.dumps(meta,indent=2)+'\n')
    def prepare():os.nice(19);resource.setrlimit(resource.RLIMIT_CPU,(cpu_seconds,cpu_seconds+1))
    # Only direct, single-process children are supported. Verify signal access
    # with a sleeping stub before starting the real computation.
    stub=subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)'])
    try:
        stub.send_signal(signal.SIGSTOP);stub.send_signal(signal.SIGCONT);stub.terminate();stub.wait(timeout=2)
    except (PermissionError,subprocess.TimeoutExpired) as error:
        meta.update(status='preflight_signal_failure_no_verifier_started',error=str(error))
        (output/'run.json').write_text(json.dumps(meta,indent=2)+'\n');raise
    start=time.monotonic();peak=0;reason=None
    with (output/'stdout.txt').open('w') as stdout,(output/'stderr.txt').open('w') as stderr:
        child=subprocess.Popen(command,stdout=stdout,stderr=stderr,preexec_fn=prepare);meta['pid']=child.pid
        (output/'run.json').write_text(json.dumps(meta,indent=2)+'\n')
        try:
            while child.poll() is None:
                time.sleep(0.04)
                if child.poll() is not None:break
                if child.poll() is not None:break
                child.send_signal(signal.SIGSTOP)
                measured=subprocess.run(['/bin/ps','-o','rss=','-p',str(child.pid)],capture_output=True,text=True)
                if measured.returncode==0 and measured.stdout.strip():peak=max(peak,int(measured.stdout.strip()))
                else:reason='RSS observation unavailable';break
                if peak>memory_mib*1024:reason='RSS guard reached';break
                if time.monotonic()-start>wall_seconds:reason='wall guard reached';break
                time.sleep(0.16);child.send_signal(signal.SIGCONT)
            if reason:child.terminate();child.send_signal(signal.SIGCONT)
            try:code=child.wait(timeout=2)
            except subprocess.TimeoutExpired:child.kill();code=child.wait()
        finally:
            if child.poll() is None:child.kill();child.wait()
    meta.update(status='completed' if code==0 and reason is None else 'stopped_or_failed_no_conclusion',exit_code=code,elapsed_seconds=time.monotonic()-start,peak_sampled_RSS_KiB=peak,stop_reason=reason)
    (output/'run.json').write_text(json.dumps(meta,indent=2)+'\n');print(json.dumps(meta));return code
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--memory-mib',type=int,default=160);p.add_argument('--cpu-seconds',type=int,default=5);p.add_argument('--wall-seconds',type=int,default=30);p.add_argument('command',nargs=argparse.REMAINDER);a=p.parse_args();command=a.command[1:] if a.command[:1]==['--'] else a.command
    if not command:p.error('command required')
    raise SystemExit(run(command,a.output.resolve(),a.memory_mib,a.cpu_seconds,a.wall_seconds))
