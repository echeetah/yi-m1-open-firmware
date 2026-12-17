#!/usr/bin/env python3
"""Bounded finite-state and composed-path review of clean-room button code."""
import hashlib
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
FILES = [BASE / 'firmware/include/m1_channel_input.h',
         BASE / 'firmware/src/channel_input.c',
         BASE / 'firmware/include/m1_button_filters.h',
         BASE / 'firmware/src/button_filters.c',
         BASE / 'tests/button_filters_review_host.c']


def run(command):
    result = subprocess.run(command, capture_output=True, text=True,
                            timeout=20, check=True)
    assert not result.stderr
    return result.stdout


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    results = []
    with tempfile.TemporaryDirectory(prefix='m1-button-review-') as tmp:
        configurations = [('-O0', []), ('-O2', []),
                          ('-O1-ubsan', ['-O1', '-fsanitize=undefined',
                                         '-fno-sanitize-recover=all'])]
        for name, extra in configurations:
            exe = Path(tmp) / name[1:]
            flags = [name] if not extra else extra
            build = ['cc', '-std=c11', *flags, '-Wall', '-Wextra', '-Werror',
                     '-pedantic', '-I', str(BASE / 'firmware/include'),
                     str(FILES[1]), str(FILES[3]), str(FILES[4]),
                     '-o', str(exe)]
            assert not run(build)
            result = json.loads(run([str(exe)]))
            assert result == {'status': 'passed', 'edge_states': 4096,
                              'range_states': 8000, 'composed_keys': 8,
                              'fifo_operations': 10000}
            results.append({'configuration': name, 'result': result})
        arm_objects = []
        arm_flags = ['-march=armv5te', '-marm', '-mfloat-abi=soft',
                     '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
                     '-Os', '-Wall', '-Wextra', '-Werror',
                     '-I', str(BASE / 'firmware/include')]
        for source in (FILES[1], FILES[3]):
            obj = Path(tmp) / (source.stem + '.o')
            assert not run(['arm-none-eabi-gcc', *arm_flags, '-c', str(source),
                            '-o', str(obj)])
            arm_objects.append(obj)
        linked = Path(tmp) / 'button-read-filter.o'
        assert not run(['arm-none-eabi-ld', '-r', *map(str, arm_objects),
                        '-o', str(linked)])
        assert not run(['arm-none-eabi-nm', '-u', str(linked)]).strip()
        arm_link = {'target': 'armv5te', 'object_size': linked.stat().st_size,
                    'object_sha256': hashlib.sha256(linked.read_bytes()).hexdigest(),
                    'undefined_symbols': []}
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {
        'status': 'passed',
        'source_sha256': {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in FILES},
        'runs': results,
        'arm_link': arm_link,
        'elapsed_seconds': time.monotonic() - start,
        'child_cpu_seconds': (after.ru_utime + after.ru_stime -
                              before.ru_utime - before.ru_stime),
        'child_maxrss_bytes': after.ru_maxrss if sys.platform == 'darwin'
                              else after.ru_maxrss * 1024,
        'limits': {'per_subprocess_timeout_seconds': 20},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'status': 'passed', 'runs': len(results),
                      'edge_states': 4096, 'range_states': 8000}))


if __name__ == '__main__':
    main()
