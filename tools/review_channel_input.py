#!/usr/bin/env python3
"""Record a bounded adversarial host review of m1_channel_read.

The optional expected phase makes the pre-fix counterexample reproducible.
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
FILES = [BASE / 'firmware/include/m1_channel_input.h',
         BASE / 'firmware/src/channel_input.c',
         BASE / 'tests/channel_input_review_host.c']


def main():
    expected = sys.argv[1]
    output = Path(sys.argv[2])
    if expected not in ('broken', 'fixed'):
        raise SystemExit('expected phase must be broken or fixed')
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    results = []
    with tempfile.TemporaryDirectory(prefix='m1-channel-review-') as tmp:
        for optimization in ('-O0', '-O2'):
            exe = Path(tmp) / optimization[1:]
            build = subprocess.run(
                ['cc', '-std=c11', optimization, '-Wall', '-Wextra', '-Werror',
                 '-pedantic', '-I', str(BASE / 'firmware/include'),
                 str(FILES[1]), str(FILES[2]), '-o', str(exe)],
                capture_output=True, text=True, timeout=15, check=True)
            assert not build.stdout and not build.stderr
            run = subprocess.run([str(exe)], capture_output=True, text=True,
                                 timeout=15, check=True)
            assert not run.stderr
            result = json.loads(run.stdout)
            assert result['status'] == -4 and result['reader_calls'] == 1
            assert result['failure_output_cleared'] == (expected == 'fixed')
            results.append({'optimization': optimization, **result})
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    record = {
        'status': 'expected_counterexample' if expected == 'broken' else 'review_passed',
        'source_sha256': {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in FILES},
        'results': results,
        'elapsed_seconds': time.monotonic() - start,
        'child_cpu_seconds': (after.ru_utime + after.ru_stime -
                              before.ru_utime - before.ru_stime),
        'child_maxrss_bytes': after.ru_maxrss if sys.platform == 'darwin'
                              else after.ru_maxrss * 1024,
        'limits': {'per_subprocess_timeout_seconds': 15},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'status': record['status'], 'results': len(results)}))


if __name__ == '__main__':
    main()
