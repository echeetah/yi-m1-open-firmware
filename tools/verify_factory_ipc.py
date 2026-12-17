#!/usr/bin/env python3
"""Execute corrected factory IPC instructions in bounded synthetic RAM.

No factory routine is replaced, patched, or skipped. Blocking insertion is
tested at its internal GCB entry; no claim of full task context roundtrip.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct

import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn import arm_const as A
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {'text': 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65',
            'rodata': '128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea',
            'data': '0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4'}
CURRENT, NEXT = 0xc15bc210, 0xc15bc200
TCB = 0xc15bc324
PACKET, OUT, ERROR = 0xc1750000, 0xc1750100, 0xc1750200
STOP, STACK = 0x2000, 0xc1810000
OBJECTS = {'sem': (0x198b78, 0x198bbc, 0xc15d1e6c),
           'flag': (0x19564c, 0x195690, 0xc15cbaec),
           'mbox': (0x1996d8, 0x19971c, 0xc15d5d18)}


def digest(b): return hashlib.sha256(b).hexdigest()
def signed(v): return v - (1 << 32) if v & 0x80000000 else v
def read(u, p): return struct.unpack('<I', u.mem_read(p, 4))[0]
def write(u, p, v): u.mem_write(p, struct.pack('<I', v & 0xffffffff))


class Factory:
    def __init__(self, blobs, cpu):
        self.u = u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.ctl_set_cpu_model({'946': A.UC_CPU_ARM_946, '926': A.UC_CPU_ARM_926}[cpu])
        u.mem_map(0x2000, 0x9b0000 - 0x2000, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(0x2000, blobs['text']); u.mem_write(0x43f800, blobs['rodata'])
        u.mem_map(0xc09b0000, 0x54000, UC_PROT_READ | UC_PROT_WRITE)
        u.mem_write(0xc09b0000, blobs['data'])
        u.mem_map(0xc1400000, 0x420000, UC_PROT_READ | UC_PROT_WRITE)
        u.reg_write(A.UC_ARM_REG_CPSR, 0xd3)
        u.reg_write(A.UC_ARM_REG_SP, STACK)
        self.calls = []
        self.trace = []
        def trace(machine, pc, size, unused):
            self.trace.append(pc)
            if pc in (0x4e18, 0x4df4, 0x53ac):
                raise AssertionError(f'unexpected dispatch/fail-stop {pc:x}')
        u.hook_add(UC_HOOK_CODE, trace)
        self.call(0x3894)
        self.timer_head = struct.unpack_from('<I', blobs['text'], 0x429c - 0x2000)[0]
        self.timer_now = struct.unpack_from('<I', blobs['text'], 0x4298 - 0x2000)[0]
        write(u, self.timer_head, self.timer_head); write(u, self.timer_head + 4, self.timer_head)

    def call(self, entry, args=(), enabled=False):
        u = self.u
        u.reg_write(A.UC_ARM_REG_CPSR, 0x13 if enabled else 0xd3)
        u.reg_write(A.UC_ARM_REG_SP, STACK)
        for r, v in zip([A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3], args):
            u.reg_write(r, v & 0xffffffff)
        if len(args) > 4: write(u, STACK, args[4])
        u.reg_write(A.UC_ARM_REG_LR, STOP)
        start = len(self.trace)
        u.emu_start(entry, STOP, count=200000)
        assert u.reg_read(A.UC_ARM_REG_PC) == STOP, 'instruction budget exceeded'
        assert u.reg_read(A.UC_ARM_REG_SP) == STACK, 'unbalanced API stack'
        result = signed(u.reg_read(A.UC_ARM_REG_R0))
        self.calls.append({'entry': f'0x{entry:x}', 'args': list(args), 'result': result,
                           'instructions': len(self.trace) - start})
        return result

    def create(self, kind, attrs=0, initial=0, maximum=9):
        initialize, create, pointer = OBJECTS[kind]
        assert self.call(initialize) == 0
        self.u.mem_write(PACKET, struct.pack('<4I', 0x12345678, attrs, initial, maximum))
        assert self.call(create, [PACKET]) == 1
        return pointer

    def ready(self, number=0, priority=5):
        t = TCB + number * 0x74
        # TCBs came from actual factory initializer. These synthetic tasks have
        # no context; only the real ready/wait operations are executed.
        following, previous = read(self.u, t), read(self.u, t + 4)
        write(self.u, previous, following); write(self.u, following + 4, previous)
        write(self.u, t, t); write(self.u, t + 4, t)
        self.u.mem_write(t + 0x22, bytes([priority]))
        write(self.u, t + 0x24, 0)
        self.call(0x39b0, [t])  # void function: result is unspecified
        write(self.u, CURRENT, t); write(self.u, NEXT, t)
        return t

    def queue(self, head):
        values = []; p = read(self.u, head)
        while p != head:
            assert len(values) < 500 and p not in values
            values.append(p); p = read(self.u, p)
        return values

    def wait(self, cb, task, request=1, timeout=-1, spec=0xc09cf114):
        write(self.u, CURRENT, task)
        write(self.u, task + 0x28, spec)
        write(self.u, task + 0x38, ERROR + (task - TCB) // 0x74 * 4)
        write(self.u, task + 0x3c, request)
        self.call(0x3f54, [cb, timeout])
        assert self.u.mem_read(task + 0x23, 1) == b'\x02'
        assert signed(read(self.u, read(self.u, task + 0x38))) == -50

    def record(self, name, detail):
        return {'name': name, **detail, 'calls': self.calls,
                'executed_instruction_count': len(self.trace),
                'executed_addresses': sorted(set(self.trace))}


def verify(cpu):
    blobs = {n: (ROOT / f'derived/factory-sequential/{n}.decompressed').read_bytes() for n in EXPECTED}
    assert {n: digest(b) for n, b in blobs.items()} == EXPECTED
    cases = []
    for attrs in [0, 1, 2, 3]:
        f = Factory(blobs, cpu); cb = f.create('sem', attrs, 2, 5); t = f.ready()
        assert f.call(0x198eec, [1, 2, 0], enabled=True) == 0
        assert read(f.u, cb + 0x14) == 0
        assert f.call(0x198eec, [1, 1, 0], enabled=True) == -50
        assert f.call(0x198d64, [1, 6]) == -43 and read(f.u, cb + 0x14) == 0
        assert f.call(0x198d64, [1, 3]) == 0 and read(f.u, cb + 0x14) == 3
        assert f.call(0x198eec, [1, 6, 0], enabled=True) == -17
        assert f.call(0x198eec, [1, 1, 0]) == -25
        cases.append(f.record('semaphore_poll_errors', {'attrs': attrs, 'count': 3}))
    for attrs in [0, 1, 2, 3]:
        f = Factory(blobs, cpu); cb = f.create('sem', attrs, 0, 6)
        tasks = [f.ready(n, p) for n, p in enumerate([7, 4, 4])]
        # FIFO insertion and stable same-priority insertion use actual GCB code.
        for t, count in zip(tasks, [4, 1, 1]): f.wait(cb, t, count)
        initial = [tasks[1], tasks[2], tasks[0]] if attrs & 1 else tasks
        assert f.queue(cb) == initial
        assert f.call(0x198d64, [1, 2]) == 0
        remaining = f.queue(cb)
        expected = [tasks[0]] if attrs & 3 else tasks
        assert remaining == expected
        assert read(f.u, cb + 0x14) == (2 if attrs == 0 else 0)
        for t in set(initial) - set(remaining):
            assert f.u.mem_read(t + 0x23, 1) == b'\x01'
            assert read(f.u, read(f.u, t + 0x38)) == 0
        cases.append(f.record('semaphore_wait_queue_signal', {'attrs': attrs, 'initial_order': initial,
                             'remaining_order': remaining, 'count': read(f.u, cb + 0x14)}))
    for priority in [2, 7, 8]:
        f = Factory(blobs, cpu); cb = f.create('sem', 1, 3, 6)
        head = f.ready(0, 7); f.wait(cb, head, 4)
        caller = f.ready(1, priority)
        assert f.call(0x198eec, [1, 1, 0], enabled=True) == (0 if priority < 7 else -50)
        assert f.queue(cb) == [head]
        cases.append(f.record('semaphore_higher_priority_immediate_bypass',
                             {'head_priority': 7, 'caller_priority': priority, 'remaining_count': read(f.u, cb + 0x14)}))
    for mode in [0, 1, 0x10, 0x11, 0x20, 0x21, 0x30, 0x31]:
        for bits, mask in [(3, 3), (1, 3), (8, 3)]:
            f = Factory(blobs, cpu); cb = f.create('flag', 8, bits); f.ready()
            satisfied = bool(bits & mask) if mode & 1 else bits & mask == mask
            assert f.call(0x1959d4, [1, mask, mode, OUT, 0], enabled=True) == (0 if satisfied else -50)
            expected = (0 if mode & 0x10 else bits & ~mask if mode & 0x20 else bits) if satisfied else bits
            assert read(f.u, cb + 0x14) == expected
            if satisfied: assert read(f.u, OUT) == bits
            cases.append(f.record('flag_poll_clear_modes', {'bits': bits, 'mask': mask, 'mode': mode,
                                 'satisfied': satisfied, 'remaining_bits': expected}))
    f = Factory(blobs, cpu); cb = f.create('flag', 8, 0x9)
    assert f.call(0x19580c, [1, 0x6]) == 0 and read(f.u, cb + 0x14) == 15
    assert f.call(0x195928, [1, 0x5]) == 0 and read(f.u, cb + 0x14) == 5
    cases.append(f.record('flag_set_and_explicit_mask_clear', {'remaining_bits': 5}))
    for clear_mode in [0, 0x10, 0x20]:
        f = Factory(blobs, cpu); cb = f.create('flag', 8, 0)
        tasks = [f.ready(n, 5) for n in range(2)]
        for n, t in enumerate(tasks):
            write(f.u, t + 0x40, 1 | clear_mode)
            write(f.u, t + 0x44, OUT + n * 4)
            f.wait(cb, t, 3, -1, 0xc09cf090)
        assert f.call(0x19580c, [1, 3]) == 0
        expected_remaining = [tasks[1]] if clear_mode else []
        assert f.queue(cb) == expected_remaining
        assert read(f.u, OUT) == 3
        assert read(f.u, cb + 0x14) == (0 if clear_mode else 3)
        cases.append(f.record('flag_multiple_waiter_set_clear_order', {'clear_mode': clear_mode,
                             'remaining_waiters': expected_remaining, 'delivered_snapshot': 3}))
    f = Factory(blobs, cpu); cb = f.create('flag', 0, 0)
    first, second = [f.ready(n, 5) for n in range(2)]
    write(f.u, first + 0x40, 0); write(f.u, first + 0x44, OUT)
    f.wait(cb, first, 1, -1, 0xc09cf090)
    write(f.u, CURRENT, second); write(f.u, NEXT, second)
    assert f.call(0x1959d4, [1, 1, 0, OUT + 4, 0], enabled=True) == -41
    assert f.queue(cb) == [first]
    cases.append(f.record('flag_single_wait_rejects_second_waiter', {'result': -41}))
    for attrs in [0, 2]:
        f = Factory(blobs, cpu); cb = f.create('mbox', attrs); f.ready()
        messages = [PACKET + 0x300 + n * 0x10 for n in range(4)]
        priorities = [3, 1, 2, 1]
        for p, pri in zip(messages, priorities):
            f.u.mem_write(p, struct.pack('<4I', 0xa5a5a5a5, pri, 0x10101010, 0x20202020))
            assert f.call(0x199894, [1, p]) == 0
            assert bytes(f.u.mem_read(p + 4, 12)) == struct.pack('<3I', pri, 0x10101010, 0x20202020)
        received = []
        for unused in messages:
            assert f.call(0x1999c4, [1, OUT, 0], enabled=True) == 0
            received.append(read(f.u, OUT))
        expected = [messages[n] for n in [1, 3, 2, 0]] if attrs else messages
        assert received == expected
        assert f.call(0x1999c4, [1, OUT, 0], enabled=True) == -50
        cases.append(f.record('mailbox_message_order_ownership', {'attrs': attrs, 'sent': messages,
                             'received': received, 'payload_preserved': True, 'allocator_not_called':
                             0x4478 not in f.trace and 0x4514 not in f.trace}))
    f = Factory(blobs, cpu); cb = f.create('mbox', 0); t = f.ready()
    f.wait(cb, t, OUT, 10, 0xc09cf174)
    message = PACKET + 0x300
    initial_message = struct.pack('<4I', 0xa5a5a5a5, 7, 0x10101010, 0x20202020)
    f.u.mem_write(message, initial_message)
    assert f.call(0x199894, [1, message]) == 0
    assert f.queue(cb) == [] and f.queue(f.timer_head) == []
    assert read(f.u, OUT) == message and read(f.u, cb + 0x14) == 0
    assert bytes(f.u.mem_read(message, 16)) == initial_message
    assert read(f.u, read(f.u, t + 0x38)) == 0 and f.u.mem_read(t + 0x23, 1) == b'\x01'
    cases.append(f.record('mailbox_direct_handoff_no_copy_or_allocator', {'message': message,
                         'all_message_bytes_preserved': True, 'timer_cancelled': True}))
    # Finite wait + actual software tick + actual timeout callback/release hook.
    f = Factory(blobs, cpu); cb = f.create('sem', 0, 0, 5); task = f.ready()
    write(f.u, f.timer_now, 100); write(f.u, f.timer_now + 4, 0)
    f.wait(cb, task, 1, 1)
    assert read(f.u, task + 0x54) == 102
    assert f.queue(f.timer_head) == [task + 0x4c]
    f.call(0x41c8)
    assert f.queue(cb) == [task] and f.u.mem_read(task + 0x23, 1) == b'\x02'
    f.call(0x41c8)
    assert f.queue(cb) == [] and f.queue(f.timer_head) == []
    assert f.u.mem_read(task + 0x23, 1) == b'\x01'
    assert signed(read(f.u, read(f.u, task + 0x38))) == -50
    assert 0x3dcc in f.trace and 0x198ee4 in f.trace
    cases.append(f.record('real_software_tick_timeout_wait_release', {'deadline': 102, 'ticks': 2,
                         'final_state': 1, 'wait_result': -50, 'release_hook_executed': True}))
    f = Factory(blobs, cpu); cb = f.create('sem', 0, 0, 5)
    first, second = [f.ready(n, 5) for n in range(2)]
    f.wait(cb, first, 4, 1); f.wait(cb, second, 2, -1)
    assert f.call(0x198d64, [1, 2]) == 0 and f.queue(cb) == [first, second]
    assert f.call(0x198d64, [1, 4]) == -43 and f.queue(cb) == [first, second]
    f.call(0x41c8); f.call(0x41c8)
    assert f.queue(cb) == [] and read(f.u, cb + 0x14) == 0
    assert signed(read(f.u, read(f.u, first + 0x38))) == -50
    assert read(f.u, read(f.u, second + 0x38)) == 0
    cases.append(f.record('semaphore_timeout_head_release_rescans_remaining_waiters',
                         {'head_result': -50, 'second_result': 0, 'overflow_did_not_wake': True}))
    f = Factory(blobs, cpu); cb = f.create('sem', 0, 0, 5); task = f.ready()
    f.wait(cb, task, 1, 10)
    assert f.call(0x198cb8, [1]) == 0
    assert signed(read(f.u, read(f.u, task + 0x38))) == -51
    assert f.queue(f.timer_head) == [] and f.u.mem_read(task + 0x23, 1) == b'\x01'
    cases.append(f.record('delete_cancels_timer_and_wakes_waiter', {'result': -51, 'final_state': 1}))
    return {'status': 'passed', 'cpu_model': cpu, 'hardware_validation': False,
            'factory_identity': EXPECTED, 'verifier_sha256': digest(Path(__file__).read_bytes()),
            'unicorn_version': unicorn.__version__, 'cases': cases,
            'scope': 'factory_actual_instructions_synthetic_valid_objects_and_RAM',
            'routines_patched_or_skipped': [],
            'limitations': ['No full blocking task dispatch roundtrip.', 'No hardware MMIO timer or camera.',
                            'API signatures are behavioral reconstruction; exact vendor source unknown.']}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cpu-model', choices=['946', '926'], default='946')
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = verify(args.cpu_model)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'status': result['status'], 'cpu_model': args.cpu_model, 'cases': len(result['cases'])}))
