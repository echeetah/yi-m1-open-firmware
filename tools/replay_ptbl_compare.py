#!/usr/bin/env python3
"""Execute the original pure PTBL comparator on volatile RAM copies.

This is a direct unit entry, not a replay of the device dispatch or a camera run.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import time

import unicorn
from unicorn import arm_const as A

from m1fw.container import parse_container
from system_headroom import Monitor
from trusted_image import Image, ROOT, sha

ORIGINAL_SHA = '360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2'
START = 0x234b48
RETURN = 0x1000
RESIDENT = 0x45545000
INPUT = 0x45547000
SP = 0x4554a000


def run_one(im, body, cpu, case, monitor):
    u = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(A.UC_CPU_ARM_946 if cpu == '946' else A.UC_CPU_ARM_926)
    u.mem_map(0x1000, 0x9b0000-0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
    u.mem_write(0x2000, im.blobs['text'])
    u.mem_write(0x43f800, im.blobs['rodata'])
    u.mem_map(RESIDENT, 0x6000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    resident = bytearray(body)
    incoming = bytearray(body)
    if case == 'entry-byte':
        incoming[12] ^= 1
    elif case == 'count-word':
        struct.pack_into('<I', incoming, 8, 12)
    elif case == 'tail-outside-comparison':
        incoming[400] ^= 1
    elif case != 'factory':
        raise ValueError(case)
    u.mem_write(RESIDENT, bytes(resident))
    u.mem_write(INPUT, bytes(incoming))
    u.reg_write(A.UC_ARM_REG_CPSR, 0xd3)
    u.reg_write(A.UC_ARM_REG_R0, RESIDENT)
    u.reg_write(A.UC_ARM_REG_R1, INPUT)
    u.reg_write(A.UC_ARM_REG_SP, SP)
    u.reg_write(A.UC_ARM_REG_LR, RETURN)
    invalid = []

    def unmapped(uc, access, address, size, value, user):
        invalid.append(dict(access=access, address=hex(address), size=size,
                            pc=hex(u.reg_read(A.UC_ARM_REG_PC))))
        return False

    u.hook_add(unicorn.UC_HOOK_MEM_INVALID, unmapped)
    monitor.check()
    error = None
    start = time.monotonic()
    try:
        u.emu_start(START, RETURN, timeout=100000, count=100000)
    except unicorn.UcError as exc:
        error = str(exc)
    pc = u.reg_read(A.UC_ARM_REG_PC)
    result = dict(cpu=cpu, case=case, direct_entry=hex(START), returned=pc == RETURN,
                  terminal_pc=hex(pc), r0=u.reg_read(A.UC_ARM_REG_R0), error=error,
                  invalid_memory=invalid, elapsed_seconds=time.monotonic()-start,
                  input_sha256=sha(incoming), resident_sha256=sha(resident),
                  input_unchanged=bytes(u.mem_read(INPUT, len(incoming))) == incoming,
                  resident_unchanged=bytes(u.mem_read(RESIDENT, len(resident))) == resident)
    if not result['returned'] or invalid or error:
        raise RuntimeError('PTBL comparator did not return cleanly: '+json.dumps(result))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    a.output.mkdir(parents=True, exist_ok=False)
    monitor = Monitor(a.output)
    im = Image()
    source = ROOT/'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
    raw = source.read_bytes()
    assert sha(raw) == ORIGINAL_SHA
    sections = parse_container(raw)
    ptbl = next(s for s in sections if s.section_id == 'PTBL')
    body = raw[ptbl.body_offset:ptbl.end_offset]
    assert len(body) == 4096
    magic, version, count = struct.unpack_from('<III', body)
    assert (magic, version, count) == (0x49455040, 1, 13)
    rows = [run_one(im, body, cpu, case, monitor)
            for cpu in ('946', '926')
            for case in ('factory', 'entry-byte', 'count-word', 'tail-outside-comparison')]
    monitor.check(force=True)
    result = dict(scope='direct isolated original comparator, not full updater or real device state',
                  original_bin_sha256=ORIGINAL_SHA,
                  trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  unicorn_version=unicorn.__version__,
                  ptbl_body_offset=ptbl.body_offset, ptbl_body_length=len(body),
                  ptbl_body_sha256=sha(body), magic=hex(magic), version=version,
                  record_count=count, compared_header_bytes=12,
                  compared_entry_bytes=count*24,
                  original_entry_bytes=im.span(START, 4), results=rows,
                  assumptions=['resident table RAM supplied as a separate copy of factory PTBL',
                               'direct comparator call ABI; no RTOS, device dispatch or NAND responses'])
    (a.output/'result.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'results': [(r['cpu'],r['case'],r['r0']) for r in rows]}))


if __name__ == '__main__':
    main()
