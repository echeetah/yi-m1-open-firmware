#!/usr/bin/env python3
"""Compare compiled frame seeding with factory context-create/task-start writes.

The factory ready-insertion call is explicitly skipped to isolate frame bytes.
No task is dispatched and no IRQ/timer/SoC behavior is simulated or executed.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct

import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as A

BASE = Path(__file__).resolve().parents[1]
FACTORY_SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
TCB = 0xc15bc2b0 + 0x74  # ID1; observed ID-stride/address expression in 0x312c.
FRAME = 0xc1700000
REGS = [A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3]


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def machine(image, base, cpu_model):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model({'946': A.UC_CPU_ARM_946, '926': A.UC_CPU_ARM_926}[cpu_model])
    uc.mem_map(base, (len(image) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(base, image)
    uc.mem_map(0xc1400000, 0x420000, UC_PROT_READ | UC_PROT_WRITE)
    uc.reg_write(A.UC_ARM_REG_CPSR, 0xdf)
    uc.reg_write(A.UC_ARM_REG_SP, 0xc18190a0)
    return uc


def call(uc, entry, args, stop):
    for reg, value in zip(REGS, args):
        uc.reg_write(reg, value)
    uc.reg_write(A.UC_ARM_REG_LR, stop)
    uc.emu_start(entry, stop, count=100_000)
    if uc.reg_read(A.UC_ARM_REG_PC) != stop:
        raise AssertionError('call did not return before instruction budget')
    return uc.reg_read(A.UC_ARM_REG_R0)


def verify(build_directory, cpu_model):
    original = (BASE / 'derived/factory-sequential/text.decompressed').read_bytes()
    if sha(original) != FACTORY_SHA:
        raise ValueError('factory model identity mismatch')
    build = json.loads((build_directory / 'build.json').read_text())
    for source in build['sources']:
        if sha((BASE / source['path']).read_bytes()) != source['sha256']:
            raise ValueError(f"stale build source: {source['path']}")
    own = (build_directory / 'emulator-fixture.raw').read_bytes()
    if sha(own) != next(item['sha256'] for item in build['files'] if item['name'] == 'emulator-fixture.raw'):
        raise ValueError('own executable identity mismatch')
    initial_words = [(0x31415927 + index * 0x1020304) & 0xffffffff for index in range(19)]
    initial = struct.pack('<19I', *initial_words)
    report = {'scope': 'controlled_frame_bytes_only_not_task_dispatch', 'hardware_validation': False,
              'unicorn_version': unicorn.__version__, 'cpu_model': cpu_model,
              'factory_sha256': sha(original), 'own_fixture_sha256': sha(own),
              'verifier_sha256': sha(Path(__file__).read_bytes()),
              'factory_ready_insertion_0x39b0': 'explicitly_skipped',
              'frame_defined_word_mask': 0x51003, 'cases': []}
    for entry in [0, 0x12345678, 0x12345679, 0xfffffffd]:
        for start, exinf in [(0, 0), (0xffffffff, 0x76543210)]:
            a = machine(original, 0x2000, cpu_model)
            a.mem_write(FRAME, initial)
            tcb = bytearray(0x74)
            struct.pack_into('<I', tcb, 0x0c, exinf)
            struct.pack_into('<I', tcb, 0x14, entry)
            struct.pack_into('<I', tcb, 0x6c, FRAME + 0x4c)
            tcb[0x20] = 5
            tcb[0x1c] = 1
            a.mem_write(TCB, bytes(tcb))
            call(a, 0x3940, [TCB], 0x2f00)
            saved_pointer = struct.unpack('<I', a.mem_read(TCB + 0x70, 4))[0]
            assert saved_pointer == FRAME
            skipped = []

            def skip_ready(uc, address, size, user_data):
                skipped.append(address)
                uc.reg_write(A.UC_ARM_REG_PC, uc.reg_read(A.UC_ARM_REG_LR))

            a.hook_add(UC_HOOK_CODE, skip_ready, begin=0x39b0, end=0x39b0)
            factory_status = call(a, 0x312c, [1, start], 0x2f00)
            assert factory_status == 0 and skipped == [0x39b0]
            factory_frame = bytes(a.mem_read(FRAME, 0x4c))
            b = machine(own, 0x10000000, cpu_model)
            b.mem_write(FRAME, initial)
            own_status = call(b, build['symbols']['m1_context_seed'], [FRAME, entry, start, exinf], 0x10000f00)
            own_frame = bytes(b.mem_read(FRAME, 0x4c))
            assert own_status == 0 and factory_frame == own_frame
            expected = list(initial_words)
            for index, value in [(0, start), (1, exinf), (12, 0),
                                  (16, 0x33 if entry & 1 else 0x13), (18, entry & ~1)]:
                expected[index] = value
            assert factory_frame == struct.pack('<19I', *expected)
            assert a.reg_read(A.UC_ARM_REG_SP) == b.reg_read(A.UC_ARM_REG_SP) == 0xc18190a0
            report['cases'].append({'entry': entry, 'start_argument': start, 'extended_information': exinf,
                                    'frame_words': expected, 'frame_sha256': sha(factory_frame),
                                    'all_76_bytes_equal': True, 'fourteen_unknown_words_preserved': True,
                                    'factory_ready_call_skipped': skipped})
    report['status'] = 'all_controlled_frame_checks_passed'
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu-model', choices=['946', '926'], default='946')
    args = parser.parse_args()
    report = verify(args.build.resolve(), args.cpu_model)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'status': report['status'], 'cases': len(report['cases']), 'cpu_model': args.cpu_model}))
