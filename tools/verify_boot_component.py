#!/usr/bin/env python3
"""Controlled ARM replay of startup RAM semantics, with explicit CP15 hook bypass.

Unicorn models CPU instructions only. This does not emulate camera hardware,
TCM, MPU, NAND, interrupts, or a kernel. The actual routines are NOT invoked on
the camera. Original factory bytes are executed only in a mapped host emulator.
"""
from pathlib import Path
import argparse
import hashlib
import json
import platform
import struct

import unicorn
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import (UC_CPU_ARM_946, UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
                              UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)

BASE = Path(__file__).resolve().parents[1]
FACTORY_SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
OLD_SHA = 'b1502556805e122dd2de12657ff6c272f0e61d52c214946ee1c883de18693516'
BSS_BEGIN, BSS_END = 0xc1400000, 0xc15bc1fc
ARENA_SLOT = 0xc15cb6dc
STACKS = {0x11: 0xc18140a0, 0x12: 0xc18150a0, 0x13: 0xc18160a0,
          0x17: 0xc18170a0, 0x1b: 0xc18180a0, 0x1f: 0xc18190a0}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def machine(image: bytes, base: int, cpu_model: str = '946'):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    # A controlled compatibility candidate, not a recovered CPU identity.
    uc.ctl_set_cpu_model({'946': UC_CPU_ARM_946, '926': UC_CPU_ARM_926}[cpu_model])
    extent = (len(image) + 4095) & ~4095
    uc.mem_map(base, extent, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(base, image)
    uc.mem_map(0xc1400000, 0x420000, UC_PROT_READ | UC_PROT_WRITE)
    uc.reg_write(UC_ARM_REG_CPSR, 0xd3)
    uc.reg_write(UC_ARM_REG_SP, 0xc18160a0)
    return uc


def reset_replay(image: bytes, base: int, stop: int, hooks: list[int], bss: bytes,
                 *, instruction_limit: int = 20_000_000, cpu_model: str = '946') -> dict:
    uc = machine(image, base, cpu_model)
    uc.mem_write(BSS_BEGIN, bss)
    uc.mem_write(ARENA_SLOT, bytes.fromhex('1122334455667788'))
    events = []

    def bypass(uc, address, size, user_data):
        events.append(address)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    for address in hooks:
        uc.hook_add(UC_HOOK_CODE, bypass, begin=address, end=address)
    error = None
    try:
        uc.emu_start(base, stop, count=instruction_limit)
    except UcError as problem:
        error = str(problem)
    pc = uc.reg_read(UC_ARM_REG_PC)
    cpsr = uc.reg_read(UC_ARM_REG_CPSR)
    stacks = {}
    for mode in STACKS:
        uc.reg_write(UC_ARM_REG_CPSR, (cpsr & ~31) | mode)
        stacks[hex(mode)] = uc.reg_read(UC_ARM_REG_SP)
    uc.reg_write(UC_ARM_REG_CPSR, cpsr)
    actual = bytes(uc.mem_read(BSS_BEGIN, BSS_END - BSS_BEGIN))
    return {'reached_stop': pc == stop and error is None, 'stop': stop, 'pc': pc,
            'error': error, 'hooks_bypassed_in_order': events, 'final_cpsr_low_byte': cpsr & 255,
            'banked_stacks': stacks, 'bss_sha256': digest(actual),
            'bss_nonzero_bytes': sum(byte != 0 for byte in actual),
            'arena_words': list(struct.unpack('<2I', uc.mem_read(ARENA_SLOT, 8)))}


def zero_replay(image: bytes, base: int, entry: int, length: int, cpu_model: str = '946') -> bytes:
    uc = machine(image, base, cpu_model)
    target = BSS_BEGIN + 0x100
    before = bytes([0xa7]) * (length + 32)
    uc.mem_write(target - 16, before)
    uc.reg_write(UC_ARM_REG_R0, target)
    uc.reg_write(UC_ARM_REG_R1, target + length)
    uc.reg_write(UC_ARM_REG_LR, base + 0x800)
    uc.emu_start(entry, base + 0x800, count=100_000)
    if uc.reg_read(UC_ARM_REG_PC) != base + 0x800:
        raise AssertionError('zero routine did not return within instruction budget')
    return bytes(uc.mem_read(target - 16, len(before)))


def verify(build_directory: Path, *, include_negative: bool = True, cpu_model: str = '946') -> dict:
    factory = (BASE / 'derived/factory-sequential/text.decompressed').read_bytes()
    if digest(factory) != FACTORY_SHA:
        raise ValueError('factory model identity mismatch')
    build = json.loads((build_directory / 'build.json').read_text())
    for source in build['sources']:
        if digest((BASE / source['path']).read_bytes()) != source['sha256']:
            raise ValueError(f"build source changed: {source['path']}")
    fixture = (build_directory / 'emulator-fixture.raw').read_bytes()
    recorded = next(file for file in build['files'] if file['name'] == 'emulator-fixture.raw')
    if digest(fixture) != recorded['sha256']:
        raise ValueError('fixture build identity mismatch')
    symbols = build['symbols']
    report = {'scope': 'controlled_instruction_replay_with_skipped_platform_calls',
              'unicorn_version': unicorn.__version__, 'cpu_model': f'ARM{cpu_model} compatibility candidate',
              'host_machine': platform.machine(), 'python_version': platform.python_version(),
              'verifier_sha256': digest(Path(__file__).read_bytes()),
              'hardware_validation': False, 'factory_sha256': digest(factory),
              'component_fixture_sha256': digest(fixture), 'cases': [], 'zero_range_cases': []}
    report['unicorn_native_libraries'] = [{'name': library.name, 'sha256': digest(library.read_bytes())}
                                          for library in sorted(Path(unicorn.__file__).parent.rglob('*.dylib'))]
    dirty = bytes([0xa5]) * (BSS_END - BSS_BEGIN)
    cases = {'dirty_bss': dirty, 'all_zero_bss': bytes(len(dirty)),
             'zero_prefix_dirty_tail': bytes(32) + dirty[32:]}
    for word in range(8):
        cases[f'probe_word_{word}_dirty'] = bytes(word * 4) + b'\x01' + bytes(len(dirty) - word * 4 - 1)
    expected_stacks = {hex(k): v for k, v in STACKS.items()}
    for label, bss in cases.items():
        factory_result = reset_replay(factory, 0x2000, 0x5304, [0x24c8, 0x2420], bss, cpu_model=cpu_model)
        own = reset_replay(fixture, 0x10000000, symbols['m1_kernel_entry'],
                           [symbols['m1_tcm_prepare'], symbols['m1_mpu_prepare']], bss, cpu_model=cpu_model)
        expected_bss = bytes(len(bss)) if any(bss[:32]) else bss
        for result in [factory_result, own]:
            assert result['reached_stop'], (label, result)
            assert result['bss_sha256'] == digest(expected_bss), (label, result)
            assert result['arena_words'] == [0xc16d7ba0, 0xc18120a0], (label, result)
            assert result['final_cpsr_low_byte'] == 0xdf, (label, result)
            for mode, expected in expected_stacks.items():
                assert result['banked_stacks'][mode] == expected, (label, mode, result)
        assert factory_result['hooks_bypassed_in_order'] == [0x24c8, 0x2420]
        assert own['hooks_bypassed_in_order'] == [symbols['m1_tcm_prepare'], symbols['m1_mpu_prepare']]
        report['cases'].append({'name': label, 'input_bss_sha256': digest(bss),
                                'expected_bss_sha256': digest(expected_bss),
                                'factory': factory_result, 'open_component': own,
                                'memory_and_mode_contract_equal': True,
                                'banked_stack_pointers_equal_at_kernel_boundary': True,
                                'scope_excludes_other_registers_and_stack_contents': True})
    for length in [0, 1, 2, 3, 4, 7, 31, 32, 33, 255, 256, 257, 511, 513, 1024]:
        a = zero_replay(factory, 0x2000, 0x20a0, length, cpu_model)
        b = zero_replay(fixture, 0x10000000, symbols['m1_zero_range'], length, cpu_model)
        expected = bytes([0xa7]) * 16 + bytes(length) + bytes([0xa7]) * 16
        assert a == b == expected, f'zero range mismatch length={length}'
        report['zero_range_cases'].append({'length': length, 'canaries_preserved': True,
                                           'factory_and_component_equal': True})
    if include_negative:
        old_path = BASE.parent / 'agent-tasks/work/unpack_original/firmware.bin.0.00008192.decompressed'
        old = old_path.read_bytes()
        if digest(old) != OLD_SHA:
            raise ValueError('old decoder negative-control identity mismatch')
        negative = reset_replay(old, 0x2000, 0x5304, [0x24c8, 0x2420], dirty,
                                instruction_limit=100_000, cpu_model=cpu_model)
        assert not negative['reached_stop'] or negative['bss_sha256'] != digest(bytes(len(dirty)))
        report['old_decoder_negative_control'] = {'sha256': OLD_SHA, 'result': negative,
                                                   'expected_memory_contract_failed': True}
    report['status'] = 'all_controlled_contract_checks_passed'
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--without-old-negative-control', action='store_true')
    parser.add_argument('--cpu-model', choices=['946', '926'], default='946')
    args = parser.parse_args()
    result = verify(args.build.resolve(), include_negative=not args.without_old_negative_control,
                    cpu_model=args.cpu_model)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps({'status': result['status'], 'reset_cases': len(result['cases']),
                      'range_cases': len(result['zero_range_cases'])}))
