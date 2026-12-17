#!/usr/bin/env python3
"""Run one Python script in this process, with self-throttling and stop limits.

No descendants, process-list access, external monitoring or solver is needed.
The RSS stop is sampled; it is not an OS memory quota. Darwin reports RSS bytes.
The timer is a real-time duty limiter, not a hard system-wide CPU percentage.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import runpy
import signal
import sys
import time


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--record', type=Path, required=True)
    p.add_argument('--cpu-seconds', type=int, default=10)
    p.add_argument('--wall-seconds', type=int, default=90)
    p.add_argument('--rss-mib', type=int, default=192)
    p.add_argument('script', type=Path)
    p.add_argument('arguments', nargs=argparse.REMAINDER)
    a = p.parse_args()
    if a.record.exists():
        p.error('refusing to replace a previous run record')
    a.record.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.nice(19)
        nice_status = 'applied'
    except PermissionError:
        nice_status = 'sandbox_denied_self_throttling_still_applies'
    resource.setrlimit(resource.RLIMIT_CPU, (a.cpu_seconds, a.cpu_seconds + 1))
    start, cpu = time.monotonic(), time.process_time()
    record = dict(status='running', script=str(a.script.resolve()), arguments=a.arguments,
                  wrapper_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  limits=dict(requested_nice=19, nice_status=nice_status,
                              run_slice_seconds=0.04, rest_seconds=0.16,
                              cpu_seconds=a.cpu_seconds, wall_seconds=a.wall_seconds,
                              sampled_rss_mib=a.rss_mib), pauses=0)
    a.record.write_text(json.dumps(record, indent=2)+'\n')

    def rss():
        n = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return n if sys.platform == 'darwin' else n * 1024

    def tick(signum, frame):
        signal.setitimer(signal.ITIMER_REAL, 0)
        if rss() > a.rss_mib * 1024**2:
            raise RuntimeError('sampled RSS limit exceeded')
        if time.monotonic() - start > a.wall_seconds:
            raise RuntimeError('wall time limit exceeded')
        record['pauses'] += 1
        time.sleep(0.16)
        signal.setitimer(signal.ITIMER_REAL, 0.04)

    def cpu_stop(signum, frame):
        raise RuntimeError('CPU time limit exceeded')

    signal.signal(signal.SIGALRM, tick)
    signal.signal(signal.SIGXCPU, cpu_stop)
    sys.argv = [str(a.script)] + a.arguments
    sys.path.insert(0, str(a.script.resolve().parent))
    code = 0
    try:
        signal.setitimer(signal.ITIMER_REAL, 0.04)
        runpy.run_path(str(a.script), run_name='__main__')
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    except BaseException as e:
        record['error'] = type(e).__name__ + ': ' + str(e)
        code = 1
        raise
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        record.update(status='completed' if code == 0 else 'stopped_or_failed_no_conclusion',
                      exit_code=code, elapsed_seconds=time.monotonic()-start,
                      cpu_seconds_used=time.process_time()-cpu, peak_rss_bytes=rss())
        a.record.write_text(json.dumps(record, indent=2)+'\n')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
