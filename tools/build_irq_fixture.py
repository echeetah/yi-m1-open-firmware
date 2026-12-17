#!/usr/bin/env python3
"""Compile independent synthetic IRQ handlers at a shared guest address.

This fixture is excluded from the firmware component. No target bytes, network
or device operations are involved. Existing output directories are refused.
"""
from pathlib import Path
import argparse,hashlib,json,subprocess
BASE=Path(__file__).resolve().parents[1]

def build(output):
    output.mkdir(parents=True,exist_ok=False)
    commands=[]
    def run(args):
        commands.append(args)
        return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT)
    source=BASE/'tests/irq_harness.S';script=BASE/'tests/irq_harness.ld'
    obj=output/'irq-handlers.o';elf=output/'irq-handlers.elf';raw=output/'irq-handlers.raw'
    run(['arm-none-eabi-gcc','-march=armv5te','-marm','-Wa,--noexecstack','-c',str(source),'-o',str(obj)])
    run(['arm-none-eabi-ld','--fatal-warnings','-T',str(script),str(obj),'-o',str(elf)])
    run(['arm-none-eabi-objcopy','-O','binary',str(elf),str(raw)])
    symbols={}
    for line in run(['arm-none-eabi-nm','--defined-only',str(elf)]).splitlines():
        parts=line.split()
        if len(parts)==3:symbols[parts[2]]=int(parts[0],16)
    report={'scope':'synthetic_IRQ_handlers_only_not_firmware','commands':commands,'symbols':symbols,
            'sources':[{'path':str(p.relative_to(BASE)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in [source,script,Path(__file__).resolve()]],
            'files':[{'name':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in sorted(output.iterdir())]}
    (output/'build.json').write_text(json.dumps(report,indent=2)+'\n')
    return report
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    print(json.dumps(build(args.output.resolve()),indent=2))
