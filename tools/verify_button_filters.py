#!/usr/bin/env python3
"""Bounded host and ARM compilation check for clean-room button filters/FIFO."""
import hashlib
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
FILES = [BASE / 'firmware/include/m1_button_filters.h',
         BASE / 'firmware/src/button_filters.c',
         BASE / 'tests/button_filters_host.c',
         BASE / 'firmware/include/m1_channel_input.h']


def call(command):
    run = subprocess.run(command, capture_output=True, text=True,
                         timeout=15, check=True)
    assert not run.stderr
    return run.stdout


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    runs = []
    with tempfile.TemporaryDirectory(prefix='m1-button-filters-') as tmp:
        for optimization in ('-O0', '-O2'):
            exe = Path(tmp) / optimization[1:]
            build = ['cc', '-std=c11', optimization, '-Wall', '-Wextra',
                     '-Werror', '-pedantic', '-I', str(BASE / 'firmware/include'),
                     str(FILES[1]), str(FILES[2]), '-o', str(exe)]
            assert not call(build)
            result = json.loads(call([str(exe)]))
            assert result['status'] == 'passed'
            runs.append({'optimization': optimization, 'result': result})
        arm_object = Path(tmp) / 'button-filters-armv5te.o'
        arm_command = ['arm-none-eabi-gcc', '-march=armv5te', '-marm',
                       '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin',
                       '-fno-stack-protector', '-Os', '-Wall', '-Wextra',
                       '-Werror', '-I', str(BASE / 'firmware/include'), '-c',
                       str(FILES[1]), '-o', str(arm_object)]
        assert not call(arm_command)
        assert not call(['arm-none-eabi-nm', '-u', str(arm_object)]).strip()
        arm = {'target': 'armv5te', 'object_size': arm_object.stat().st_size,
               'object_sha256': hashlib.sha256(arm_object.read_bytes()).hexdigest(),
               'undefined_symbols': []}
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {
        'status': 'passed',
        'source_sha256': {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in FILES},
        'runs': runs,
        'arm_compile': arm,
        'elapsed_seconds': time.monotonic() - start,
        'child_cpu_seconds': (after.ru_utime + after.ru_stime -
                              before.ru_utime - before.ru_stime),
        'child_maxrss_bytes': after.ru_maxrss if sys.platform == 'darwin'
                              else after.ru_maxrss * 1024,
        'limits': {'per_subprocess_timeout_seconds': 15},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'status': 'passed', 'runs': len(runs),
                      'arm_object_bytes': arm['object_size']}))


if __name__ == '__main__':
    main()
