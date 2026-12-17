#!/usr/bin/env python3
"""Concrete bounded execution and independently injected mutation controls."""
import argparse,hashlib,json,subprocess,time
from pathlib import Path
BASE=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--steps',type=int,default=5);p.add_argument('--output',required=True);p.add_argument('--sanitize',action='store_true');a=p.parse_args()
out=Path(a.output).resolve();out.mkdir(parents=True,exist_ok=True)
sources=[BASE/'firmware/src'/f'{s}.c' for s in ['ipc','timer','task_core','heap','ready_queue','task_context']]
driver=Path(__file__).with_name('exhaustive.c');harness=driver.with_name('harness.c')
flags=['-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-pedantic',f'-DSTEPS={a.steps}','-I',str(BASE/'firmware/include')]
if a.sanitize:flags+=['-fsanitize=address,undefined','-fno-sanitize-recover=all']
mutations=[('lost-credit',0,'s->count-=w->request;status=detach(w,0,1);','status=detach(w,0,1);'),('early-timeout',1,'queue->now+(uint32_t)delay+UINT64_C(1)','queue->now+(uint32_t)delay'),('retained-timer',0,'status=m1_timer_cancel(&s->timeout);if(status!=0)return M1_TASK_CORRUPT;','status=0; /* mutation: do not cancel finite wait timer */')]
results=[]
for name,index,old,new in [('original',0,'',''),*mutations]:
 used=list(sources)
 if name!='original':
  s=used[index].read_text();assert s.count(old)==1
  path=out/f'{name}-{used[index].name}';path.write_text(s.replace(old,new));used[index]=path
 exe=out/name;cmd=['cc',*flags,str(driver),*[str(s) for s in used],'-o',str(exe)]
 subprocess.run(cmd,check=True,capture_output=True,text=True)
 t=time.monotonic();r=subprocess.run([str(exe)],capture_output=True,text=True)
 (out/f'{name}.stdout').write_text(r.stdout);(out/f'{name}.stderr').write_text(r.stderr)
 results.append({'name':name,'compile_command':cmd,'exit_code':r.returncode,'seconds':time.monotonic()-t,'stdout':r.stdout,'stderr':r.stderr})
 assert (r.returncode==0)==(name=='original')
meta={'tool_version':subprocess.check_output(['cc','--version'],text=True).splitlines()[0],'steps':a.steps,'sanitizers':a.sanitize,'results':results,'source_sha256':{str(s):hashlib.sha256(s.read_bytes()).hexdigest() for s in [driver,harness,*sources,*sorted((BASE/'firmware/include').glob('*.h'))]}}
(out/'run.json').write_text(json.dumps(meta,indent=2)+'\n')
print(json.dumps({'status':'passed','output':str(out),'cases':len(results)}))
