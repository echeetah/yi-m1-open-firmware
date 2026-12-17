#!/usr/bin/env python3
"""Compile and run only the clean-room channel-input host test.

No firmware image is executed. Builds are temporary and are removed on exit.
"""
import hashlib
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SOURCES = [
    BASE / 'firmware/include/m1_channel_input.h',
    BASE / 'firmware/src/channel_input.c',
    BASE / 'tests/channel_input_host.c',
]


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    runs = []
    with tempfile.TemporaryDirectory(prefix='m1-channel-input-') as tmp:
        for optimization in ('-O0', '-O2'):
            exe = Path(tmp) / ('channel-' + optimization[1:])
            command = [
                'cc', '-std=c11', optimization, '-Wall', '-Wextra', '-Werror',
                '-pedantic', '-I', str(BASE / 'firmware/include'),
                str(SOURCES[1]), str(SOURCES[2]), '-o', str(exe),
            ]
            build = subprocess.run(command, capture_output=True, text=True,
                                   timeout=15, check=True)
            test = subprocess.run([str(exe)], capture_output=True, text=True,
                                  timeout=15, check=True)
            assert not build.stdout and not build.stderr
            runs.append({'optimization': optimization,
                         'compiler': command[0],
                         'result': json.loads(test.stdout),
                         'stderr': test.stderr, 'exit_code': test.returncode})
        arm_object = Path(tmp) / 'channel-armv5te.o'
        arm_command = [
            'arm-none-eabi-gcc', '-march=armv5te', '-marm',
            '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-Os', '-Wall', '-Wextra', '-Werror',
            '-I', str(BASE / 'firmware/include'), '-c', str(SOURCES[1]),
            '-o', str(arm_object),
        ]
        arm_build = subprocess.run(arm_command, capture_output=True, text=True,
                                   timeout=15, check=True)
        assert not arm_build.stdout and not arm_build.stderr
        undefined = subprocess.run(['arm-none-eabi-nm', '-u', str(arm_object)],
                                   capture_output=True, text=True, timeout=15,
                                   check=True)
        assert not undefined.stdout.strip() and not undefined.stderr
        arm_record = {'target': 'armv5te', 'object_size': arm_object.stat().st_size,
                      'object_sha256': hashlib.sha256(arm_object.read_bytes()).hexdigest(),
                      'undefined_symbols': []}
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {
        'status': 'passed',
        'source_sha256': {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in SOURCES},
        'runs': runs,
        'arm_compile': arm_record,
        'elapsed_seconds': time.monotonic() - start,
        'child_cpu_seconds': ((after.ru_utime + after.ru_stime) -
                              (before.ru_utime + before.ru_stime)),
        'child_maxrss_bytes': after.ru_maxrss if sys.platform == 'darwin'
                              else after.ru_maxrss * 1024,
        'limits': {'per_compile_timeout_seconds': 15,
                   'per_test_timeout_seconds': 15},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'status': record['status'], 'runs': len(runs),
                      'arm_compile': arm_record['target'],
                      'child_maxrss_bytes': record['child_maxrss_bytes']}))


if __name__ == '__main__':
    main()
