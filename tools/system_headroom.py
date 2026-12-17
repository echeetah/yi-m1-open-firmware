"""Read-only macOS headroom sampling for one bounded offline workload.

Free+inactive+speculative is a conservative reclamation indicator, not a promise
that every inactive page can be reclaimed without I/O. Historical swap totals
are not current swap rates. No process is stopped or modified by this module.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import time


def command(argv):
    r=subprocess.run(argv,capture_output=True,text=True,timeout=4)
    return dict(command=argv,returncode=r.returncode,stdout=r.stdout,stderr=r.stderr)


def snapshot(*,budget_mib=256,reserve_mib=3072,previous=None):
    vm=command(['/usr/bin/vm_stat'])
    pressure=command(['/usr/bin/memory_pressure','-Q'])
    hardware=command(['/usr/sbin/sysctl','hw.memsize','hw.logicalcpu'])
    thermal=command(['/usr/bin/pmset','-g','therm'])
    raw=dict(vm_stat=vm,memory_pressure=pressure,hardware=hardware,thermal=thermal)
    m=re.search(r'page size of (\d+) bytes',vm['stdout'])
    page=int(m[1]) if m else None
    fields={k:int(v) for k,v in re.findall(r'^([^\n:]+):\s+(\d+)\.',vm['stdout'],re.M)}
    cpus=re.search(r'hw.logicalcpu:\s*(\d+)',hardware['stdout'])
    total=re.search(r'hw.memsize:\s*(\d+)',hardware['stdout'])
    pct=re.search(r'free percentage:\s*(\d+)%',pressure['stdout'])
    load=os.getloadavg()
    available=(sum(fields[k] for k in ('Pages free','Pages inactive','Pages speculative'))*page
               if page and all(k in fields for k in ('Pages free','Pages inactive','Pages speculative')) else None)
    own=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform!='darwin':own*=1024
    sample=dict(sampled_at_utc=datetime.now(timezone.utc).isoformat(),epoch=time.time(),
                page_bytes=page,total_bytes=int(total[1]) if total else None,
                logical_cpus=int(cpus[1]) if cpus else None,load_average=list(load),
                free_inactive_speculative_bytes=available,
                memory_pressure_reported_percent=int(pct[1]) if pct else None,
                throttled_pages=fields.get('Pages throttled'),
                cumulative_swapouts_pages=fields.get('Swapouts'),
                own_peak_rss_bytes=own,raw=raw,
                limits=dict(task_budget_mib=budget_mib,reserve_mib=reserve_mib,
                            maximum_load_per_logical_cpu=0.6,minimum_pressure_reported_percent=35))
    reasons=[]
    if available is None or sample['logical_cpus'] is None or pct is None:
        reasons.append('required system headroom telemetry unavailable')
    else:
        if available<(reserve_mib+budget_mib)*1024**2:reasons.append('reclamation indicator below task budget plus reserve')
        if int(pct[1])<35:reasons.append('memory_pressure reported percentage below 35')
        if load[0]>sample['logical_cpus']*0.6:reasons.append('one-minute load exceeds conservative gate')
    if fields.get('Pages throttled',0)>0:reasons.append('macOS reports throttled memory pages')
    if own>budget_mib*1024**2:reasons.append('workload peak RSS exceeds its budget')
    therm=thermal['stdout']+thermal['stderr']
    sample['thermal_telemetry_available']='Failed' not in therm and 'Error:' not in therm
    for key in ('CPU_Speed_Limit','Scheduler_Limit'):
        value=re.search(key+r'\s*=\s*(\d+)',therm)
        if value and int(value[1])<100:reasons.append('reported '+key+' below 100')
    if previous and page and previous.get('cumulative_swapouts_pages') is not None:
        elapsed=max(0.01,sample['epoch']-previous['epoch'])
        growth=max(0,fields.get('Swapouts',0)-previous['cumulative_swapouts_pages'])*page
        sample['swapout_growth_bytes']=growth;sample['swapout_rate_bytes_per_second']=growth/elapsed
        if growth/elapsed>64*1024**2:reasons.append('swapout growth above 64 MiB/s')
    sample.update(allowed=not reasons,stop_reasons=reasons,
                  interpretation='admission and sampled stop only; not a hard OS quota or thermal guarantee')
    return sample


class Monitor:
    def __init__(self,directory,budget_mib=256,reserve_mib=3072):
        self.path=Path(directory)/'headroom.jsonl';self.previous=None;self.budget=budget_mib;self.reserve=reserve_mib
        self.last=0
        self.check(force=True)

    def check(self,force=False):
        if not force and time.monotonic()-self.last<2:return
        s=snapshot(budget_mib=self.budget,reserve_mib=self.reserve,previous=self.previous)
        with self.path.open('a') as f:f.write(json.dumps(s)+'\n')
        self.previous=s;self.last=time.monotonic()
        if not s['allowed']:raise RuntimeError('headroom stop: '+', '.join(s['stop_reasons']))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--budget-mib',type=int,default=256);a=p.parse_args()
    s=snapshot(budget_mib=a.budget_mib)
    with a.output.open('x') as f:json.dump(s,f,indent=2)
    print(json.dumps({k:v for k,v in s.items() if k!='raw'}))
    raise SystemExit(0 if s['allowed'] else 2)
