#!/usr/bin/env python3
"""Differential ARM replay: real startup routines, explicitly modeled CP15/TCM.

Unlike the earlier RAM-only replay, no platform function is skipped. Every
executed MRC/MCR p15 is intercepted and logged against synthetic input registers.
The ITCM load-mode write sink is separate from backing RAM. The model does not
simulate actual MPU enforcement, cache contents, pipeline ordering or SoC buses.
"""
from pathlib import Path
import argparse
import hashlib
import json
import struct

import unicorn
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn import arm_const as A
from cp15_model import ShadowCP15, condition_passed, decode_transfer, tcm_transfer_length

BASE = Path(__file__).resolve().parents[1]
FACTORY_SHA = 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65'
BSS_BEGIN, BSS_END = 0xc1400000, 0xc15bc1fc
ARENA_SLOT = 0xc15cb6dc
REGISTERS = [getattr(A, 'UC_ARM_REG_R' + str(index)) for index in range(13)] + [A.UC_ARM_REG_SP, A.UC_ARM_REG_LR, A.UC_ARM_REG_PC]
SAVED_REGISTERS = {reg: 0x50000000 + reg * 0x010101 for reg in REGISTERS[4:12]}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def aligned(value):
    return (value + 4095) & ~4095


def replay(image: bytes, base: int, entry: int, stop: int, inputs: dict,
           low_backing: bytes, cpu_model: str, full_reset: bool) -> dict:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model({'946': A.UC_CPU_ARM_946, '926': A.UC_CPU_ARM_926}[cpu_model])
    itcm_size, dtcm_size = tcm_transfer_length(inputs['itcm_code']), tcm_transfer_length(inputs['dtcm_code'])
    if max(itcm_size, dtcm_size) > 0x100000 or inputs['cache_code'] > 8:
        raise ValueError('controlled test exceeds explicit size/work boundary')
    low_extent = aligned(max(0x2000 + 4445304, len(low_backing)))
    uc.mem_map(0, low_extent, UC_PROT_ALL)
    uc.mem_write(0, low_backing)
    if base:
        if base < low_extent:
            uc.mem_write(base, image)
        else:
            uc.mem_map(base, aligned(len(image)), UC_PROT_ALL)
            uc.mem_write(base, image)
    uc.mem_map(0x28000000, aligned(dtcm_size + 4096), UC_PROT_ALL)
    uc.mem_write(0x28000000, bytes([0xa6]) * (dtcm_size + 32))
    uc.mem_map(0xc1400000, 0x420000, UC_PROT_ALL)
    uc.mem_write(BSS_BEGIN, bytes([0xa5]) * (BSS_END - BSS_BEGIN))
    uc.mem_write(ARENA_SLOT, bytes.fromhex('1122334455667788'))
    uc.reg_write(A.UC_ARM_REG_CPSR, inputs['cpsr'])
    initial_sp = 0xc18190a0
    uc.reg_write(A.UC_ARM_REG_SP, initial_sp)
    uc.reg_write(A.UC_ARM_REG_LR, stop)
    for reg, value in SAVED_REGISTERS.items():
        uc.reg_write(reg, value)
    state = ShadowCP15(inputs['itcm_code'], inputs['dtcm_code'], inputs['cache_code'], inputs['control'])
    itcm = bytearray(bytes([0xa9]) * itcm_size)
    itcm_seen = bytearray(itcm_size)
    dtcm_seen = bytearray(dtcm_size)
    boundary_violations = []
    call_alignment_violations = []

    def transfer(uc, address, size, transfer_info):
        operation, key, register, condition = transfer_info
        cpsr = uc.reg_read(A.UC_ARM_REG_CPSR)
        if condition_passed(condition, cpsr):
            if register == 15:
                raise AssertionError('unmodeled CP15 transfer to/from PC')
            if operation == 'read':
                uc.reg_write(REGISTERS[register], state.read(key))
            else:
                state.write(key, uc.reg_read(REGISTERS[register]))
        uc.reg_write(A.UC_ARM_REG_PC, address + 4)

    # Only selected CP15 instructions receive callbacks; ARM loops execute natively.
    for offset in range(0, len(image) - 3, 4):
        word = struct.unpack_from('<I', image, offset)[0]
        info = decode_transfer(word)
        if info:
            uc.hook_add(UC_HOOK_CODE, transfer, info, begin=base + offset, end=base + offset)
        elif base == 0x10000000 and (word & 0x0f000000 == 0x0b000000 or word & 0x0ffffff0 == 0x012fff30):
            def check_call_alignment(uc, address, size, condition):
                if condition_passed(condition, uc.reg_read(A.UC_ARM_REG_CPSR)) and uc.reg_read(A.UC_ARM_REG_SP) % 8:
                    call_alignment_violations.append(address)
            uc.hook_add(UC_HOOK_CODE, check_call_alignment, word >> 28, begin=base + offset, end=base + offset)

    def memory_write(uc, access, address, size, value, user_data):
        if address < itcm_size:
            if (state.control & 0xc0000) != 0xc0000 or address + size > itcm_size:
                boundary_violations.append(['ITCM write outside modeled load operation', address, size, state.control])
                return
            itcm[address:address + size] = value.to_bytes(size, 'little')
            itcm_seen[address:address + size] = bytes([1]) * size
        elif 0x28000000 <= address < 0x28000000 + dtcm_size:
            if (state.control & 0x30000) != 0x30000 or address + size > 0x28000000 + dtcm_size:
                boundary_violations.append(['DTCM write outside modeled load operation', address, size, state.control])
                return
            offset = address - 0x28000000
            dtcm_seen[offset:offset + size] = bytes([1]) * size

    uc.hook_add(UC_HOOK_MEM_WRITE, memory_write, begin=0, end=itcm_size - 1)
    uc.hook_add(UC_HOOK_MEM_WRITE, memory_write, begin=0x28000000, end=0x28000000 + dtcm_size - 1)
    error = None
    try:
        uc.emu_start(entry, stop, count=30_000_000)
    except UcError as problem:
        error = str(problem)
    pc = uc.reg_read(A.UC_ARM_REG_PC)
    bss = bytes(uc.mem_read(BSS_BEGIN, BSS_END - BSS_BEGIN))
    result = {'reached_stop': pc == stop and error is None, 'pc': pc, 'error': error,
              'cp15_events': state.events,
              'cp15_final_registers': {','.join(map(str, key)): value for key, value in sorted(state.registers.items())},
              'itcm_sha256': sha(itcm), 'itcm_bytes_written': sum(itcm_seen),
              'itcm_expected_sha256': sha(low_backing[:itcm_size]),
              'backing_low_unchanged': bytes(uc.mem_read(0, itcm_size)) == low_backing[:itcm_size],
              'dtcm_sha256': sha(uc.mem_read(0x28000000, dtcm_size)), 'dtcm_bytes_written': sum(dtcm_seen),
              'dtcm_end_canary_preserved': bytes(uc.mem_read(0x28000000 + dtcm_size, 32)) == bytes([0xa6]) * 32,
              'bss_sha256': sha(bss), 'arena_words': list(struct.unpack('<2I', uc.mem_read(ARENA_SLOT, 8))),
              'final_cpsr_low_byte': uc.reg_read(A.UC_ARM_REG_CPSR) & 255,
              'final_sp': uc.reg_read(A.UC_ARM_REG_SP), 'boundary_violations': boundary_violations,
              'call_alignment_violations': call_alignment_violations,
              'callee_saved_preserved': all(uc.reg_read(reg) == value for reg, value in SAVED_REGISTERS.items())}
    if full_reset:
        result['bss_cleared'] = bss == bytes(len(bss))
    return result


def verify(build_directory: Path, cpu_model: str) -> dict:
    factory = (BASE / 'derived/factory-sequential/text.decompressed').read_bytes()
    if sha(factory) != FACTORY_SHA:
        raise ValueError('factory identity mismatch')
    build = json.loads((build_directory / 'build.json').read_text())
    for source in build['sources']:
        if sha((BASE / source['path']).read_bytes()) != source['sha256']:
            raise ValueError(f"stale source: {source['path']}")
    own = (build_directory / 'emulator-fixture.raw').read_bytes()
    expected_sha = next(file['sha256'] for file in build['files'] if file['name'] == 'emulator-fixture.raw')
    if sha(own) != expected_sha:
        raise ValueError('fixture identity mismatch')
    symbols = build['symbols']
    # The two guests start with identical low RAM. Gaps are synthetic pattern,
    # initialized sections are factory-model bytes. Own code is outside this RAM.
    low = bytearray((bytes(range(256)) * ((0x2000 + len(factory) + 255)//256))[:0x2000 + len(factory)])
    low[0x2000:0x2000 + len(factory)] = factory
    source_container = BASE.parent / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
    import sys
    sys.path.insert(0, str(BASE / 'tools'))
    from m1fw.container import parse_container
    main = parse_container(source_container.read_bytes())[0].body
    for begin, end in [(0, 0x44), (0x80, 0x16c), (0x1000, 0x17a4), (0x1800, 0x180c)]:
        low[begin:end] = main[begin:end]
    low = bytes(low)
    report = {'scope': 'full_real_platform_routines_with_explicit_CP15_TCM_register_model',
              'hardware_validation': False, 'cpu_model': cpu_model, 'unicorn_version': unicorn.__version__,
              'factory_sha256': sha(factory), 'open_fixture_sha256': sha(own),
              'verifier_sha256': sha(Path(__file__).read_bytes()),
              'cp15_model_sha256': sha((BASE / 'tools/cp15_model.py').read_bytes()),
              'low_ram_initial_sha256': sha(low),
              'assumptions': ['synthetic CP15 identification/control inputs, not device captures',
                              'all CP15 MRC/MCR intercepted; no platform function skipped',
                              'ITCM load-mode write sink separate from backing RAM',
                              'cache commands recorded; actual caching, MPU enforcement, barriers and buses not simulated'],
              'cases': []}
    cases = [(3, 3, 0, 0x78, 0xdf), (4, 5, 2, 0x2078, 0x1f),
             (5, 4, 3, 0x81078, 0x5f), (6, 6, 5, 0xf307d, 0x9f),
             (0, 0, 0, 0x78, 0x1f), (1, 2, 1, 0x78, 0xdf)]
    for itcm, dtcm, cache, control, cpsr in cases:
        inputs = {'itcm_code': itcm, 'dtcm_code': dtcm, 'cache_code': cache, 'control': control, 'cpsr': cpsr}
        for operation, factory_entry, own_entry, full in [
                ('tcm_prepare', 0x24c8, symbols['m1_tcm_prepare'], False),
                ('mpu_prepare', 0x2420, symbols['m1_mpu_prepare'], False),
                ('full_reset_to_kernel_boundary', 0x2000, symbols['m1_reset'], True)]:
            a = replay(factory, 0x2000, factory_entry, 0x5304 if full else 0x2f00,
                       inputs, low, cpu_model, full)
            b = replay(own, 0x10000000, own_entry, symbols['m1_kernel_entry'] if full else 0x10000f00,
                       inputs, low, cpu_model, full)
            assert not b['call_alignment_violations'], (inputs, operation, b['call_alignment_violations'])
            for result in (a, b):
                assert result['reached_stop'], (inputs, operation, result)
                assert not result['boundary_violations'], (inputs, operation, result)
                assert result['final_sp'] == 0xc18190a0, (inputs, operation, result)
                assert result['final_cpsr_low_byte'] == (0xdf if full else cpsr), (inputs, operation, result)
                if not full:
                    assert result['callee_saved_preserved'], (inputs, operation, result)
                if operation != 'mpu_prepare':
                    assert result['itcm_bytes_written'] == tcm_transfer_length(itcm), (inputs, operation, result)
                    assert result['itcm_sha256'] == result['itcm_expected_sha256'], (inputs, operation, result)
                    assert result['backing_low_unchanged'], (inputs, operation, result)
                    assert result['dtcm_sha256'] == sha(bytes(tcm_transfer_length(dtcm))), (inputs, operation, result)
                    assert result['dtcm_bytes_written'] == tcm_transfer_length(dtcm), (inputs, operation, result)
                    assert result['dtcm_end_canary_preserved'], (inputs, operation, result)
                if full:
                    assert result['bss_cleared'] and result['arena_words'] == [0xc16d7ba0, 0xc18120a0]
            for key in ['cp15_events', 'cp15_final_registers', 'itcm_sha256', 'dtcm_sha256',
                        'bss_sha256', 'arena_words', 'final_cpsr_low_byte', 'final_sp']:
                assert a[key] == b[key], (inputs, operation, key)
            if operation != 'mpu_prepare':
                writes = [event['value'] for event in a['cp15_events']
                          if event['operation'] == 'write' and event['key'] == [0, 7, 14, 2]]
                expected = [way | index for way in (0, 0x40000000, 0x80000000, 0xc0000000)
                            for index in range(0, 128 << cache, 32)]
                assert writes == expected, (inputs, operation, 'cache sweep')
            if operation != 'tcm_prepare':
                regs = a['cp15_final_registers']
                assert [regs[f'0,6,{index},0'] for index in range(8)] == [0x3f, 0x37, 0x4000003b, 0x8000003b, 0xc000003b, 0x17, 0, 0]
                assert regs['0,5,0,2'] == regs['0,5,0,3'] == 0x633363
                assert regs['0,2,0,0'] == regs['0,2,0,1'] == regs['0,3,0,0'] == 0x12
            report['cases'].append({'inputs': inputs, 'operation': operation,
                                    'factory': a, 'open_component': b,
                                    'ordered_cp15_trace_and_memory_equal': True})
    # A syntactically valid one-bit mask mutation must fail the comparison.
    # No source, object or firmware file is changed; the guest buffer is local.
    begin = symbols['m1_mpu_prepare'] - 0x10000000
    end = symbols['m1_irq_lock'] - 0x10000000
    candidates = [offset for offset in range(begin, end, 4)
                  if struct.unpack_from('<I', own, offset)[0] == 0xe3a01012]
    assert len(candidates) == 1, 'mutation control needs one identified mask instruction'
    mutant = bytearray(own)
    struct.pack_into('<I', mutant, candidates[0], 0xe3a01010)
    inputs = {'itcm_code': 3, 'dtcm_code': 3, 'cache_code': 0, 'control': 0x78, 'cpsr': 0xdf}
    expected = replay(factory, 0x2000, 0x2420, 0x2f00, inputs, low, cpu_model, False)
    altered = replay(bytes(mutant), 0x10000000, symbols['m1_mpu_prepare'], 0x10000f00,
                     inputs, low, cpu_model, False)
    assert altered['reached_stop'] and altered['callee_saved_preserved']
    assert expected['cp15_events'] != altered['cp15_events']
    assert expected['cp15_final_registers']['0,2,0,0'] == 0x12
    assert altered['cp15_final_registers']['0,2,0,0'] == 0x10
    report['mutation_control'] = {'operation': 'mpu_prepare', 'mutated_guest_offset': candidates[0],
                                  'old_word': '0xe3a01012', 'new_word': '0xe3a01010',
                                  'guest_reached_return': True, 'ordered_trace_difference_detected': True,
                                  'incorrect_cache_mask_detected': True, 'files_modified': False}
    report['status'] = 'all_controlled_cp15_contract_checks_passed'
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
