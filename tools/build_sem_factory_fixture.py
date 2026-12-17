#!/usr/bin/env python3
"""Compile supplied test application only; factory image is never linked/edited."""
from pathlib import Path
import argparse,hashlib,json,subprocess
from arm_elf import segments
BASE=Path(__file__).resolve().parents[1]
def build(output,own_core=None):
    output.mkdir(parents=True,exist_ok=False);commands=[]
    def run(command):
        commands.append(command)
        result=subprocess.run(command,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        if result.returncode:raise RuntimeError(result.stdout)
        return result.stdout
    sources=[BASE/'tests/sem_factory_harness.c',BASE/'tests/sem_factory_harness.S',BASE/'tests/firmware_harness.ld',Path(__file__).resolve(),BASE/'tools/arm_elf.py']
    objects=[];extra=[];core_manifest=None
    if own_core:
        core_manifest=json.loads((own_core/'build.json').read_text())
        for item in core_manifest['sources']:assert hashlib.sha256((BASE/item['path']).read_bytes()).hexdigest()==item['sha256']
        for item in core_manifest['files']:assert hashlib.sha256((own_core/item['name']).read_bytes()).hexdigest()==item['sha256']
        extra=['-DSEM_OWN','-I',str(BASE/'firmware/include')]
    for source in sources[:2]:
        obj=output/(source.name.replace('.','_')+'.o');objects.append(str(obj))
        run(['arm-none-eabi-gcc','-march=armv5te','-marm','-mfloat-abi=soft','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wa,--noexecstack','-Os','-Wall','-Wextra','-Werror',*extra,'-c',str(source),'-o',str(obj)])
    elf=output/'application.elf';run(['arm-none-eabi-ld','--fatal-warnings','--entry','sem_boot','-T',str(sources[2]),*objects,*([str(own_core/'m1-boot-component.o')] if own_core else []),'-o',str(elf)])
    unresolved=run(['arm-none-eabi-nm','-u',str(elf)]);assert not unresolved
    symbols={line.split()[2]:int(line.split()[0],16) for line in run(['arm-none-eabi-nm','--defined-only',str(elf)]).splitlines() if len(line.split())==3}
    result={'scope':'own_kernel_with_same_supplied_application' if own_core else 'supplied_synthetic_application_only_original_kernel_loaded_separately','own_core':str(own_core) if own_core else None,'own_core_build_sha256':hashlib.sha256((own_core/'build.json').read_bytes()).hexdigest() if own_core else None,'commands':commands,'symbols':symbols,'undefined_symbols':[],
            'load_segments':segments(elf.read_bytes()),'sources':[{'path':str(p.relative_to(BASE)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sources],
            'files':[{'name':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(output.iterdir()) if p.is_file()]}
    (output/'build.json').write_text(json.dumps(result,indent=2)+'\n');return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--own-core',type=Path);a=p.parse_args();print(json.dumps(build(a.output.resolve(),a.own_core.resolve() if a.own_core else None),indent=2))
