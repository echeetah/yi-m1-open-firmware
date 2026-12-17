#!/usr/bin/env python3
"""Link own task runtime with executable synthetic ARM/Thumb C programs."""
from pathlib import Path
import argparse,hashlib,json,subprocess
from build_boot_component import build as build_core
from arm_elf import segments
BASE=Path(__file__).resolve().parents[1]
def build(output):
    output.mkdir(parents=True,exist_ok=False);core=build_core(output/'core');commands=[]
    def run(args):
        commands.append(args);return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT)
    flags=['-march=armv5te','-mfloat-abi=soft','-ffreestanding','-fno-builtin','-fno-stack-protector',
           '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wa,--noexecstack','-Os','-Wall','-Wextra','-Werror','-I',str(BASE/'firmware/include')]
    objects=[];sources=[]
    for name in ['task_harness.c','task_harness_thumb.c','task_harness.S']:
        source=BASE/'tests'/name;obj=output/(name.replace('.','_')+'.o');sources.append(source)
        run(['arm-none-eabi-gcc',*flags,'-mthumb' if '_thumb' in name else '-marm','-c',str(source),'-o',str(obj)]);objects.append(str(obj))
    script=BASE/'tests/firmware_harness.ld';elf=output/'task-fixture.elf';raw=output/'task-fixture.raw'
    run(['arm-none-eabi-ld','--fatal-warnings','-T',str(script),str(output/'core/m1-boot-component.o'),*objects,'-o',str(elf)])
    run(['arm-none-eabi-objcopy','-O','binary',str(elf),str(raw)])
    symbols={}
    for line in run(['arm-none-eabi-nm','--defined-only',str(elf)]).splitlines():
        parts=line.split()
        if len(parts)==3:symbols[parts[2]]=int(parts[0],16)
    sources.extend([script,Path(__file__).resolve(),BASE/'tools/arm_elf.py'])
    report={'scope':'own_executable_test_tasks_not_camera_kernel_boot','commands':commands,'symbols':symbols,'core_build':'core/build.json',
            'load_segments':segments(elf.read_bytes()),'sources':[{'path':str(p.relative_to(BASE)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sources],
            'files':[{'name':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in sorted(output.iterdir()) if p.is_file()]}
    (output/'build.json').write_text(json.dumps(report,indent=2)+'\n');return report
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    print(json.dumps(build(args.output.resolve()),indent=2))
