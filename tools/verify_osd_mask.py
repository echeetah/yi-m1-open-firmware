#!/usr/bin/env python3
"""Bounded host and freestanding ARMv5TE checks of the open OSD mask model."""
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
SOURCE = BASE / 'firmware/src/osd_mask.c'
HEADER = BASE / 'firmware/include/m1_osd_mask.h'
TESTS = [BASE / 'tests/osd_mask_host.c', BASE / 'tests/osd_mask_review_host.c']
CONTRACT = BASE / 'evidence/osd-layer-gate-v5.json'


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15,
                            check=True)
    if result.stderr:
        raise RuntimeError(result.stderr)
    return result.stdout


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    host_runs = []
    configs = [('-O0', ['-O0']), ('-O2', ['-O2']),
               ('UBSan', ['-O1', '-fsanitize=undefined',
                          '-fno-sanitize-recover=all'])]
    with tempfile.TemporaryDirectory(prefix='m1-osd-mask-') as tmp:
        for name, flags in configs:
            for test in TESTS:
                exe = Path(tmp) / (name.lstrip('-') + '-' + test.stem)
                command = ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                           '-pedantic', *flags, '-I', str(INCLUDE),
                           str(SOURCE), str(test), '-o', str(exe)]
                assert run(command) == ''
                observed = json.loads(run([str(exe)]))
                expected = ({'status': 'passed', 'scenarios': 2}
                            if test.name == 'osd_mask_host.c' else
                            {'status': 'passed', 'exhaustive_cases': 1048576,
                             'high_word_cases': 180, 'negative_cases': 3})
                assert observed == expected, (name, test.name, observed)
                host_runs.append({'configuration': name, 'test': test.name,
                                  'result': observed})

        obj = Path(tmp) / 'osd_mask-armv5te.o'
        command = ['arm-none-eabi-gcc', '-std=c11', '-march=armv5te', '-marm',
                   '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin',
                   '-fno-stack-protector', '-Os', '-Wall', '-Wextra', '-Werror',
                   '-pedantic', '-I', str(INCLUDE), '-c', str(SOURCE),
                   '-o', str(obj)]
        assert run(command) == ''
        undefined = run(['arm-none-eabi-nm', '-u', str(obj)]).strip()
        assert undefined == '', undefined
        arm = {'target': 'armv5te', 'object_bytes': obj.stat().st_size,
               'object_sha256': hashlib.sha256(obj.read_bytes()).hexdigest(),
               'undefined_symbols': []}

    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    files = [HEADER, SOURCE, *TESTS, CONTRACT]
    record = {
        'status': 'passed',
        'source_sha256': {str(p.relative_to(BASE)):
                          hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in files},
        'host_runs': host_runs,
        'arm_compile': arm,
        'elapsed_seconds': time.monotonic() - start,
        'child_cpu_seconds': (after.ru_utime + after.ru_stime -
                              before.ru_utime - before.ru_stime),
        'child_maxrss_bytes': after.ru_maxrss if sys.platform == 'darwin'
                              else after.ru_maxrss * 1024,
        'limits': {'per_subprocess_timeout_seconds': 15},
        'scope': 'Own C only; no vendor firmware, emulator, camera or MMIO',
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'status': 'passed', 'host_runs': len(host_runs),
                      'arm_object_bytes': arm['object_bytes']}))


if __name__ == '__main__':
    main()
