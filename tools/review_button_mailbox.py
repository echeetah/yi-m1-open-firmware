#!/usr/bin/env python3
"""Run a finite-state negative review of the independent mailbox C adapter."""
import hashlib
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
FILES = [
    BASE / 'firmware/include/m1_button_filters.h',
    BASE / 'firmware/include/m1_button_mailbox.h',
    BASE / 'firmware/src/button_filters.c',
    BASE / 'firmware/src/button_mailbox.c',
    BASE / 'tests/button_mailbox_review_host.c',
]


def run(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=15,
                            check=True)
    if result.stderr:
        raise RuntimeError(result.stderr)
    return result.stdout


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    start = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    host_runs = []
    with tempfile.TemporaryDirectory(prefix='m1-button-mailbox-review-') as tmp:
        for name, flags in [('-O0', ['-O0']), ('-O2', ['-O2']),
                            ('UBSan', ['-O1', '-fsanitize=undefined',
                                       '-fno-sanitize-recover=all'])]:
            exe = Path(tmp) / name.lstrip('-')
            command = ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                       '-pedantic', *flags, '-I', str(BASE / 'firmware/include'),
                       str(BASE / 'firmware/src/button_filters.c'),
                       str(BASE / 'firmware/src/button_mailbox.c'),
                       str(BASE / 'tests/button_mailbox_review_host.c'),
                       '-o', str(exe)]
            if run(command):
                raise RuntimeError('compiler produced unexpected stdout')
            result = json.loads(run([str(exe)]))
            expected = {'status': 'passed', 'mode_inputs': 262144,
                        'matrix_cases': 480, 'mutation_cases': 1}
            if result != expected:
                raise AssertionError((name, result))
            host_runs.append({'configuration': name, 'result': result})
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {
        'status': 'passed',
        'source_sha256': {str(p.relative_to(BASE)):
                          hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in FILES},
        'host_runs': host_runs,
        'elapsed_seconds': time.monotonic() - start,
        'child_cpu_seconds': (after.ru_utime + after.ru_stime -
                              before.ru_utime - before.ru_stime),
        'child_maxrss_bytes': after.ru_maxrss if sys.platform == 'darwin'
                              else after.ru_maxrss * 1024,
        'limits': {'per_subprocess_timeout_seconds': 15},
        'scope': 'Own C code on host only; no vendor firmware, emulator, or camera',
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'status': 'passed', 'host_runs': len(host_runs)}))


if __name__ == '__main__':
    main()
