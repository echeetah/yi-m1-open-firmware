#!/usr/bin/env python3
"""One reached partial-save IRQ boundary per process; durable small output."""
from pathlib import Path
import argparse,json
from verify_sem_factory_chain import execute
from verify_task_runtime import sha
def verify(build,cpu,pc,output):
    assert pc in range(0x4e3c,0x4e6c,4)
    output.mkdir(parents=True,exist_ok=False)
    result={'status':'reached_original_partial_save_IRQ_return_preserved','hardware_validation':False,'cpu':cpu,'probe_PC':pc,
            'producer_sha256':sha(Path(__file__)),'shared_verifier_sha256':sha(Path(__file__).with_name('verify_sem_factory_chain.py')),
            'fixture_sha256':sha(build/'application.elf'),'build_sha256':sha(build/'build.json'),
            'scope':'one first-reached SVC dispatch boundary, original IRQ timer-demux with no pending timer; unchanged synthetic application outcome',
            'case':execute(build,cpu,1,output/'trace.json.gz',pc)}
    (output/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'status':result['status'],'cpu':cpu,'PC':hex(pc)}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--cpu',choices=['946','926'],required=True);p.add_argument('--pc',type=lambda x:int(x,0),required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();verify(a.build.resolve(),a.cpu,a.pc,a.output.resolve())
