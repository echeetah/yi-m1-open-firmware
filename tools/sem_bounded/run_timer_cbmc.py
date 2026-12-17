#!/usr/bin/env python3
"""CBMC actual timer component proof; finite, explicitly bounded, no stubs."""
import argparse,hashlib,json,subprocess,time
from pathlib import Path
BASE=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--cbmc',required=True);p.add_argument('--output',required=True);p.add_argument('--mutation',choices=['early-timeout','late-cancel']);a=p.parse_args()
out=Path(a.output).resolve();out.mkdir(parents=True,exist_ok=True)
harness=Path(__file__).with_name('timer_harness.c');source=BASE/'firmware/src/timer.c'
if a.mutation:
 s=source.read_text()
 if a.mutation=='early-timeout':old='queue->now+(uint32_t)delay+UINT64_C(1)';new='queue->now+(uint32_t)delay'
 else:old='--queue->count; event->owner=0; event->next=event; event->previous=event;';new='--queue->count; event->next=event; event->previous=event;'
 assert s.count(old)==1;source=out/'timer.c';source.write_text(s.replace(old,new))
cmd=[a.cbmc,str(harness),str(source),'-I',str(BASE/'firmware/include'),'--arch','arm','--32','--flush','--unwind','6','--unwinding-assertions','--bounds-check','--pointer-check','--signed-overflow-check','--div-by-zero-check','--pointer-overflow-check','--json-ui']
meta={'command':cmd,'mutation':a.mutation,'tool_version':subprocess.check_output([a.cbmc,'--version'],text=True).strip(),'source_sha256':{str(s):hashlib.sha256(s.read_bytes()).hexdigest() for s in [harness,source,BASE/'firmware/include/m1_timer.h']},'bounds':'actual timer.c, 2 events finite delay1..2, now0 or UINT64_MAX-1, 5 actions cancel0/cancel1/tick, exact queue/callback/FIFO/wrap oracle','unwinding_assertions':True}
(out/'run.json').write_text(json.dumps(meta,indent=2)+'\n');t=time.monotonic()
try:
 with (out/'result.json').open('w') as f:r=subprocess.run(cmd,stdout=f,stderr=subprocess.PIPE,text=True)
except KeyboardInterrupt:
 meta.update(terminal_state='interrupted; no verification conclusion',elapsed_seconds=time.monotonic()-t)
 (out/'run.json').write_text(json.dumps(meta,indent=2)+'\n')
 raise
meta.update(exit_code=r.returncode,elapsed_seconds=time.monotonic()-t,stderr=r.stderr)
(out/'run.json').write_text(json.dumps(meta,indent=2)+'\n')
print(json.dumps({'exit_code':r.returncode,'seconds':meta['elapsed_seconds'],'output':str(out)}))
raise SystemExit(0 if (r.returncode==10 if a.mutation else r.returncode==0) else 1)
