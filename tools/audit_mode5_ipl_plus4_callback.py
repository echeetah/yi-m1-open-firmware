#!/usr/bin/env python3
"""Resolve the saved IPL boot-structure +4 callback before its first NAND read."""

import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone.arm import ARM_OP_MEM, ARM_REG_PC


ROOT = Path(__file__).resolve().parents[2]
IPL = ROOT / 'agent-tasks/work/unpack_original/firmware.bin.2.IPL'
EXPECTED = '3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4'
BASE = 0x23000000
BIAS = 0x4000


def sha(b):
    return hashlib.sha256(b).hexdigest()


def offset(address):
    raw = BIAS + address - BASE
    assert 0 <= raw < 0x20000
    return raw


def u32(blob, address):
    return struct.unpack_from('<I', blob, offset(address))[0]


def window(blob, start, end, mode):
    md = capstone.Cs(capstone.CS_ARCH_ARM, mode)
    md.detail = True
    rows = []
    for ins in md.disasm(blob[offset(start):offset(end)], start):
        row = dict(vma=f'0x{ins.address:08x}', raw_offset=f'0x{offset(ins.address):05x}',
                   bytes_hex=ins.bytes.hex(), mnemonic=ins.mnemonic, operands=ins.op_str)
        for op in ins.operands:
            if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC and not op.mem.index:
                pc = (ins.address + 4) & ~3 if mode == capstone.CS_MODE_THUMB else ins.address + 8
                address = pc + op.mem.disp
                row['literal'] = dict(address=f'0x{address:08x}', value=f'0x{u32(blob, address):08x}')
        rows.append(row)
    return rows


def check(rows, address, mnemonic, operands):
    row = next(x for x in rows if x['vma'] == f'0x{address:08x}')
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED
    arm = capstone.CS_MODE_ARM
    thumb = capstone.CS_MODE_THUMB
    setup = window(blob, 0x230028f0, 0x230029f0, arm)
    caller = window(blob, 0x230002b8, 0x230002fc, arm)
    callback = window(blob, 0x230042f4, 0x2300431c, arm)
    controller = window(blob, 0x2300459c, 0x2300471c, arm)
    nand_init = window(blob, 0x2300a2f2, 0x2300a338, thumb)

    status_ptrs = {
        0: check(setup, 0x23002918, 'ldr', 'r2, [pc, #0xe0]'),
        1: check(setup, 0x23002964, 'ldr', 'r2, [pc, #0xb8]'),
        2: check(setup, 0x23002990, 'ldr', 'r2, [pc, #0xa0]'),
        3: check(setup, 0x230029b4, 'ldr', 'r2, [pc, #0x8c]'),
    }
    assert {k: x['literal']['value'] for k, x in status_ptrs.items()} == {
        0: '0x00000000', 1: '0x230042f4', 2: '0x00000000', 3: '0x00000000'}
    for address in (0x2300291c, 0x23002968, 0x23002994, 0x230029b8):
        check(setup, address, 'str', 'r2, [r4, #4]')
    check(caller, 0x230002e4, 'ldr', 'r2, [r6, #4]')
    check(caller, 0x230002e8, 'blx', 'r2')
    check(callback, 0x230042f8, 'mov', 'r0, #0')
    check(callback, 0x230042fc, 'bl', '#0x2300459c')
    check(callback, 0x23004300, 'blx', '#0x2300a2f2')
    check(controller, 0x230045a0, 'ldr', 'ip, [pc, #0x224]')
    check(controller, 0x23004654, 'mov', 'r0, #1')
    check(controller, 0x23004664, 'mov', 'r0, #0x21800000')
    check(controller, 0x230046cc, 'ldr', 'r3, [pc, #0x12c]')
    check(nand_init, 0x2300a300, 'bl', '#0x2300a08e')
    check(nand_init, 0x2300a314, 'bl', '#0x23008dbc')
    check(nand_init, 0x2300a324, 'bl', '#0x23009d1a')
    assert u32(blob, 0x2300d258) == 0x300a8000
    assert u32(blob, 0x2300d430) == 0
    assert u32(blob, 0x2300d42c) == 0
    assert next(x for x in controller if x['vma'] == '0x230045a0')['literal']['value'] == '0x2300d430'

    result = {
        'scope': 'saved initial +4 callback selection and first-level bodies; no complete transitive or hardware-effect proof',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'status_plus4_pointers': {str(k): x['literal'] for k, x in status_ptrs.items()},
        'windows': {'status_setup': setup, 'indirect_caller': caller,
                    'status1_callback': callback, 'controller_init': controller,
                    'thumb_nand_init': nand_init},
        'saved_data': {'0x2300d258': '0x300a8000', '0x2300d430': '0x00000000',
                       '0x2300d42c': '0x00000000'},
        'limits': [
            'The actual boot status, intervening modifications of the boot structure, and return of all callees are unknown.',
            'The controller initializer is shown only at its first level; indexed target and runtime state can vary.',
            'The Thumb initializer invokes NAND/MMIO helpers whose nested writes, DMA, and controller behavior are not classified.',
            'No complete IPL/BootROM readback census or live RAM/NAND observation is established.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
