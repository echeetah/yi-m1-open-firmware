#!/usr/bin/env python3
"""Local, source-and-evidence reproduction archive; no original firmware image.
Writes a new archive/staging directory; never publishes or sends it anywhere.
"""
from pathlib import Path
import argparse,gzip,hashlib,json,shutil,tarfile
BASE=Path(__file__).resolve().parents[1];ROOT=BASE.parent;E=BASE/'evidence/sem-deep'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def package(tag):
    selected=set()
    def add(p):
        if p.is_file() and '__pycache__'not in p.parts and p.suffix!='.pyc':selected.add(p)
    for folder in ['firmware','tools','tests']:
        for p in (BASE/folder).rglob('*'):add(p)
    docs=['SEM_DEEP_VERIFICATION_RU.md','SEM_INPUT_PROVENANCE_RU.md','SEM_MODEL_CHECK_RU.md','SEM_BOUNDED_VERIFICATION_RU.md','SEM_TIMER_BINDING_ERRATA_RU.md','IPC_FACTORY_CONTRACT_RU.md']
    for name in docs:add(BASE/'research'/name)
    if (ROOT/'LICENSE').exists():add(ROOT/'LICENSE')
    for p in E.glob('verified-*.json'):add(p)
    for p in E.glob('verified-*-traces/*.json.gz'):add(p)
    for folder in ['application-factory-verified','application-own-verified','contract-final-946','contract-final-926']:
        for p in (E/folder).rglob('*'):add(p)
    for p in (BASE/'evidence/ipc-timers/verified-core').iterdir():add(p)
    for p in (E/'single-probes').rglob('*'):
        if p.name in ['result.json','trace.json.gz','run.json','terminal-observation.json','stdout.txt','stderr.txt']:add(p)
    for folder in ['inputs','model','bounded/native5-final-controls','bounded/minimal-controls','bounded/small-relative-guarded','bounded/small-arithmetic-guarded']:
        for p in (E/folder).rglob('*'):
            if p.suffix in ['.json','.gz','.md','.py','.c','.txt','.cfg','.tla','.stdout','.stderr']:add(p)
    for name in ['bounded/tool-provenance.json','bounded/cbmc-official-release.json','bounded/cbmc-bottle-metadata.json','bounded/arm32-canonical-bound3-correct-unwind/run.json','bounded/timer-arm32-bound5-unsandboxed/run.json','shared-comparison.json','final-goal-audit.json','REPRODUCE.md','run_resource_guard_group_signals_snapshot.py']:
        add(E/name)
    for p in E.glob('verified-*-guard/*.json'):add(p)
    staging=E/f'package-{tag}';staging.mkdir(exist_ok=False)
    files=[]
    for p in sorted(selected):
        rel=p.relative_to(ROOT);dest=staging/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,dest)
        files.append({'path':str(rel),'bytes':p.stat().st_size,'sha256':sha(p)})
    inventory={'scope':'own source, supplied test images, models and evidence; original ZIP/bin/decoded sections/CBMC/TLC binaries excluded','files':files}
    (staging/'PACKAGE_INVENTORY.json').write_text(json.dumps(inventory,indent=2)+'\n')
    archive=E/f'yi-m1-sem-offline-proof-{tag}.tar.gz'
    with archive.open('xb') as raw:
        with gzip.GzipFile(fileobj=raw,mode='wb',compresslevel=1,mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode='w|') as tar:
                for p in sorted(staging.rglob('*')):
                    if p.is_file():tar.add(p,arcname=str(p.relative_to(staging)),recursive=False)
    expected={f['path']:f['sha256'] for f in files};checked=0
    with tarfile.open(archive,'r|gz') as tar:
        for member in tar:
            if member.name in expected:
                stream=tar.extractfile(member);digest=hashlib.sha256()
                while chunk:=stream.read(65536):digest.update(chunk)
                assert digest.hexdigest()==expected[member.name],member.name;checked+=1
    assert checked==len(files)
    result={'archive_path':str(archive.relative_to(ROOT)),'archive_sha256':sha(archive),'archive_bytes':archive.stat().st_size,'archive_verified_by_streaming_member_hashes':True,'files':files}
    (E/'package-manifest.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:result[k] for k in ['archive_path','archive_sha256','archive_bytes']}))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--tag',required=True);a=p.parse_args();package(a.tag)
