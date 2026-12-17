#!/usr/bin/env python3
"""Resolve the base of STRB 0x2cd29c through its concrete callees."""

import json
from pathlib import Path
import sys

import capstone

from trusted_image import Image, sha


def instructions(image, start, end):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    return list(md.disasm(image.read(start, end - start), start))


def writes(rows, reg):
    return [f'0x{x.address:08x}' for x in rows if reg in x.regs_access()[1]]


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    prior_path = Path(__file__).resolve().parents[1] / 'evidence/mode5-carrier-value-predicates-224.json'
    prior = json.loads(prior_path.read_text())
    remaining = set(prior['remaining_possible_byte_one_by_value_filter'])
    assert '0x002cd29c' in remaining and len(remaining) == 23

    setter = image.disasm(0x2cd0f0, 0x2cd0f4)[0]
    store = image.disasm(0x2cd29c, 0x2cd2a0)[0]
    assert (setter['mnemonic'], setter['operands'], setter['literal']['u32']) == (
        'ldr', 'r4, [pc, #0xfa0]', '0xc1598af0')
    assert (store['mnemonic'], store['operands']) == ('strb', 'r0, [r4, #0x1cc]')
    destination_address = 0xc1598af0 + 0x1cc
    assert destination_address == 0xc1598cbc and destination_address != 0xc1403ab0

    caller = instructions(image, 0x2cd0f4, 0x2cd2a0)
    assert writes(caller, capstone.arm.ARM_REG_R4) == []
    calls = [(f'0x{x.address:08x}', x.op_str) for x in caller if x.mnemonic == 'bl']
    assert calls == [
        ('0x002cd0fc', '#0x18df70'), ('0x002cd10c', '#0x18df70'),
        ('0x002cd120', '#0x27cf44'), ('0x002cd130', '#0x18e8f0'),
        ('0x002cd200', '#0x18e8f0'), ('0x002cd220', '#0x18e8f0'),
        ('0x002cd238', '#0x18e8f0'),
    ]
    memset = instructions(image, 0x18df70, 0x18e000)
    getter = instructions(image, 0x27cf44, 0x27cf50)
    divider = instructions(image, 0x18e8f0, 0x18e9cc)
    assert writes(memset, capstone.arm.ARM_REG_R4) == []
    assert writes(getter, capstone.arm.ARM_REG_R4) == []
    assert writes(divider, capstone.arm.ARM_REG_R4) == []
    assert not [x for x in memset + getter + divider if x.mnemonic in ('bl', 'blx')]
    assert image.disasm(0x18dfec, 0x18e000)[0]['mnemonic'] == 'bxeq'
    assert image.disasm(0x18dffc, 0x18e000)[0]['mnemonic'] == 'bx'
    assert image.disasm(0x27cf4c, 0x27cf50)[0]['mnemonic'] == 'bx'
    assert image.disasm(0x18e9c8, 0x18e9cc)[0]['mnemonic'] == 'bx'
    zero_branch = image.disasm(0x18e900, 0x18e908)
    assert [(x['mnemonic'], x['operands']) for x in zero_branch] == [
        ('movs', 'r2, r0'), ('beq', '#0xf6ac')]

    fp_init = image.disasm(0x2cd084, 0x2cd0b0)
    by_pc = {int(x['vma'], 16): x for x in fp_init}
    assert (by_pc[0x2cd08c]['mnemonic'], by_pc[0x2cd08c]['operands']) == ('mov', 'r1, #1')
    assert (by_pc[0x2cd094]['mnemonic'], by_pc[0x2cd094]['operands']) == ('ldrh', 'r0, [r6, #0x7c]')
    assert (by_pc[0x2cd09c]['mnemonic'], by_pc[0x2cd09c]['operands']) == ('lsl', 'fp, r1, r0')
    assert (by_pc[0x2cd0a0]['mnemonic'], by_pc[0x2cd0a0]['operands']) == ('and', 'fp, fp, #0xff')
    assert (by_pc[0x2cd0a8]['mnemonic'], by_pc[0x2cd0a8]['operands']) == ('cmp', 'r0, #4')
    assert (by_pc[0x2cd0ac]['mnemonic'], by_pc[0x2cd0ac]['operands']) == ('movhs', 'fp, #1')
    possible_fp = set()
    for shift in range(65536):
        fp = ((1 << shift) & 0xffffffff) & 0xff if shift < 32 else 0
        if ((fp - 1) & 0xffffffff) >= 4:
            fp = 1
        possible_fp.add(fp)
    assert possible_fp == {1, 2, 4}
    assert image.disasm(0x2cd12c, 0x2cd134)[0]['operands'] == 'r0, #0x64'
    for pc in [0x2cd1fc, 0x2cd21c, 0x2cd234]:
        row = image.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == ('mov', 'r0, fp')
    assert writes(instructions(image, 0x2cd0b0, 0x2cd29c), capstone.arm.ARM_REG_FP) == []
    assert not writes(memset + getter + divider, capstone.arm.ARM_REG_FP)
    # The only outward direct branch in the divider is its zero-input branch.
    for row in image.disasm(0x18e8f0, 0x18e9cc):
        if row['mnemonic'] in {'b', 'beq', 'bne', 'blo', 'bhi', 'bhs', 'bls', 'bge', 'blt', 'bgt', 'ble'}:
            destination = int(row['operands'].lstrip('#'), 16)
            assert 0x18e8f0 <= destination < 0x18e9cc or (
                int(row['vma'], 16) == 0x18e904 and destination == 0xf6ac)
    external = [(branch_target, x['vma']) for branch_target, rows in image.branch_candidates(range(0x2cd0f4, 0x2cd2a0, 4)).items()
                for x in rows if not 0x2cd07c <= int(x['vma'], 16) < 0x2cd29c]
    assert external == []

    result = {
        'scope': 'ordinary direct A32 path from function 0x2cd07c through STRB 0x2cd29c',
        'manifest_sha256': sha((image.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'predecessor_224_evidence_sha256': sha(prior_path.read_bytes()),
        'base_setter': setter, 'store': store, 'resolved_destination': f'0x{destination_address:08x}',
        'main_direct_calls_between_setter_and_store': calls,
        'main_r4_writes_after_setter': [],
        'callee_ranges_examined': ['0x18df70..0x18dffc', '0x27cf44..0x27cf4c', '0x18e8f0..0x18e9c8'],
        'callee_r4_writes_and_calls': [],
        'divider_zero_branch': zero_branch,
        'caller_fp_initialization': fp_init,
        'possible_fp_values_from_halfword': sorted(possible_fp),
        'divider_call_inputs': ['0x64', 'fp', 'fp', 'fp'],
        'external_direct_branches_after_base_setter': external,
        'base_unresolved_count_after': 35,
        'value_not_excluded_and_base_unresolved_after': sorted(remaining - {'0x002cd29c'}),
        'limits': [
            'Computed jumps into the middle of the caller/callees, exceptions, code mutation and asynchronous corruption are not modeled.',
            'This resolves one exact A32 STRB candidate, not range copies, STM, Thumb, IPL/BootROM or DMA.',
            'No NVRAM source, restored-byte survival or real backend mode 5 execution follows.',
        ],
    }
    assert len(result['value_not_excluded_and_base_unresolved_after']) == 22
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(output), 'destination': hex(destination_address),
                      'base_unresolved': 35, 'value_and_base_unresolved': 22}))


if __name__ == '__main__':
    main()
