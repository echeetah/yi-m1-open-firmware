#!/usr/bin/env python3
"""Bounded host scenarios and freestanding ARM compile for mailbox adapter."""
import hashlib
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
INCLUDE = BASE / 'firmware/include'
SOURCES = [BASE / 'firmware/src/button_filters.c',
           BASE / 'firmware/src/button_mailbox.c']
FILES = [BASE / 'firmware/include/m1_button_filters.h',
         BASE / 'firmware/include/m1_button_mailbox.h',
         BASE / 'firmware/include/m1_channel_input.h',
         *SOURCES, BASE / 'tests/button_mailbox_host.c']


def call(args):
    run = subprocess.run(args, capture_output=True, text=True, timeout=15,
                         check=True)
    assert not run.stderr, run.stderr
    return run.stdout


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    host_runs = []
    with tempfile.TemporaryDirectory(prefix='m1-button-mailbox-') as tmp:
        for name, flags in [('-O0', ['-O0']), ('-O2', ['-O2']),
                            ('UBSan', ['-O1', '-fsanitize=undefined',
                                       '-fno-sanitize-recover=all'])]:
            exe = Path(tmp) / name.lstrip('-')
            command = ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                       '-pedantic', *flags, '-I', str(INCLUDE),
                       *map(str, SOURCES), str(BASE / 'tests/button_mailbox_host.c'),
                       '-o', str(exe)]
            assert not call(command)
            result = json.loads(call([str(exe)]))
            assert result == {'status': 'passed', 'scenarios': 4}
            host_runs.append({'configuration': name, 'result': result})

        objects = []
        for source in SOURCES:
            obj = Path(tmp) / (source.stem + '.o')
            command = ['arm-none-eabi-gcc', '-march=armv5te', '-marm',
                       '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin',
                       '-fno-stack-protector', '-Os', '-Wall', '-Wextra',
                       '-Werror', '-I', str(INCLUDE), '-c', str(source),
                       '-o', str(obj)]
            assert not call(command)
            objects.append(obj)
        combined = Path(tmp) / 'button-mailbox-combined.o'
        assert not call(['arm-none-eabi-ld', '-r', *map(str, objects),
                         '-o', str(combined)])
        undefined = call(['arm-none-eabi-nm', '-u', str(combined)]).strip()
        assert undefined == '', undefined
        arm = {'target': 'armv5te', 'combined_object_size': combined.stat().st_size,
               'combined_object_sha256': hashlib.sha256(combined.read_bytes()).hexdigest(),
               'undefined_symbols': []}
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {
        'status': 'passed',
        'source_sha256': {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in FILES},
        'host_runs': host_runs,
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
    print(json.dumps({'status': 'passed', 'host_runs': len(host_runs),
                      'arm_object_bytes': arm['combined_object_size']}))


if __name__ == '__main__':
    main()
