#!/usr/bin/env python3
"""Read-only audit of initial IPL storage callbacks by boot status."""

import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone


ROOT = Path(__file__).resolve().parents[2]
IPL = ROOT / 'agent-tasks/work/unpack_original/firmware.bin.2.IPL'
EXPECTED_SHA256 = '3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4'
BASE = 0x23000000
BIAS = 0x4000

ANCHORS = {
    0x23000284: ('mov', 'r4, r0'),
    0x23000288: ('mov', 'r6, r1'),
    0x230002b8: ('mov', 'r1, sp'),
    0x230002bc: ('mov', 'r0, r6'),
    0x230002c0: ('bl', '#0x23002884'),
    0x230002e4: ('ldr', 'r2, [r6, #4]'),
    0x230002e8: ('blx', 'r2'),
    0x23000414: ('add', 'r1, sp, #4'),
    0x23000418: ('add', 'r0, sp, #0x30'),
    0x2300041c: ('bl', '#0x2300027c'),
    0x2300042c: ('add', 'r0, sp, #0x30'),
    0x23000430: ('bl', '#0x23000398'),
    0x23000488: ('ldr', 'r5, [pc, #0x100]'),
    0x2300048c: ('ldr', 'r1, [sp, #0x1c]'),
    0x23000494: ('blx', 'r1'),
    0x2300288c: ('mov', 'r5, r1'),
    0x23002890: ('ldr', 'r6, [pc, #0x15c]'),
    0x23002894: ('ldr', 'r7, [pc, #0x15c]'),
    0x23002898: ('ldr', 'sl, [pc, #0x15c]'),
    0x230028ac: ('ldr', 'r2, [r5]'),
    0x230028b0: ('cmp', 'r2, #0'),
    0x230028b4: ('cmpne', 'r2, #1'),
    0x230028b8: ('cmpne', 'r2, #2'),
    0x230028bc: ('cmpne', 'r2, #3'),
    0x230028e4: ('mov', 'r2, #0x2c'),
    0x230028e8: ('mov', 'r1, #0'),
    0x230028ec: ('bl', '#0x2300bed0'),
    0x230028f0: ('ldr', 'r2, [r5]'),
    0x230028f4: ('str', 'r2, [r4]'),
    0x230028fc: ('subs', 'r2, r2, #1'),
    0x23002900: ('blo', '#0x23002918'),
    0x23002904: ('beq', '#0x23002964'),
    0x23002908: ('cmp', 'r2, #2'),
    0x2300290c: ('blo', '#0x23002990'),
    0x23002910: ('beq', '#0x230029b4'),
    0x23002930: ('ldr', 'r2, [pc, #0xd4]'),
    0x23002934: ('str', 'r2, [r4, #0x18]'),
    0x23002940: ('ldr', 'r2, [pc, #0xcc]'),
    0x23002944: ('str', 'r2, [r4, #0x20]'),
    0x23002974: ('ldr', 'r2, [pc, #0xb0]'),
    0x23002978: ('str', 'r2, [r4, #0x18]'),
    0x2300297c: ('ldr', 'r2, [pc, #0xac]'),
    0x23002980: ('str', 'r2, [r4, #0x20]'),
    0x23002990: ('ldr', 'r2, [pc, #0xa0]'),
    0x230029a8: ('ldr', 'r2, [pc, #0x94]'),
    0x230029b0: ('b', '#0x230029d4'),
    0x230029c4: ('str', 'sl, [r4, #0x18]'),
    0x230029c8: ('str', 'r7, [r4, #0x20]'),
    0x2300bed0: ('tst', 'r0, #3'),
    0x2300bef0: ('and', 'ip, r1, #0xff'),
    0x2300bef4: ('orr', 'ip, ip, ip, lsl #8'),
    0x2300bef8: ('cmp', 'r2, #0x40'),
    0x2300befc: ('orr', 'ip, ip, ip, lsl #16'),
    0x2300bf00: ('blo', '#0x2300bf58'),
    0x2300bf58: ('subs', 'r2, r2, #4'),
    0x2300bf5c: ('strhs', 'ip, [r3], #4'),
    0x2300bf60: ('subshs', 'r2, r2, #4'),
    0x2300bf64: ('strhs', 'ip, [r3], #4'),
    0x2300bf68: ('bhs', '#0x2300bf58'),
}


def raw(vma):
    off = BIAS + vma - BASE
    assert 0 <= off < 0x20000
    return off


def sha(data):
    return hashlib.sha256(data).hexdigest()


def literal(blob, insn):
    off = raw(insn)
    word = struct.unpack_from('<I', blob, off)[0]
    assert (word & 0x0f7f0000) == 0x051f0000, hex(insn)
    displacement = word & 0xfff
    slot = insn + 8 + (displacement if word & 0x00800000 else -displacement)
    return {'instruction': f'0x{insn:08x}', 'slot': f'0x{slot:08x}',
            'value': f'0x{struct.unpack_from("<I", blob, raw(slot))[0]:08x}'}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED_SHA256
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    anchors = {}
    for vma, expected in ANCHORS.items():
        off = raw(vma)
        ins = next(md.disasm(blob[off:off + 4], vma), None)
        assert ins and (ins.mnemonic, ins.op_str) == expected, (hex(vma), ins, expected)
        anchors[f'0x{vma:08x}'] = {'raw_offset': f'0x{off:05x}',
                                    'bytes_hex': blob[off:off + 4].hex(),
                                    'mnemonic': ins.mnemonic, 'operands': ins.op_str}
    ptrs = {
        'status0_callback_18': literal(blob, 0x23002930),
        'status0_loader_20': literal(blob, 0x23002940),
        'status1_callback_18': literal(blob, 0x23002974),
        'status1_loader_20': literal(blob, 0x2300297c),
        'status3_callback_18': literal(blob, 0x23002898),
        'status3_loader_20': literal(blob, 0x23002894),
    }
    assert [p['value'] for p in ptrs.values()] == [
        '0x00000000', '0x00000000', '0x2300437c', '0x2300432c',
        '0x00000000', '0x00000000']
    evidence = {
        'scope': 'initial storage callback fields +0x18/+0x20 in 0x23002884 for statuses 0..3, tied to main-stack boot structure at sp+4; no proof of values after later callees',
        'ipl_sha256': sha(blob), 'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'literal_pointers': ptrs,
        'initial_fields_after_memset_and_branch': {
            'status_0': {'callback_18': '0x00000000', 'loader_20': '0x00000000'},
            'status_1': {'callback_18': '0x2300437c', 'loader_20': '0x2300432c'},
            'status_2': {'callback_18': '0x00000000', 'loader_20': '0x00000000'},
            'status_3': {'callback_18': '0x00000000', 'loader_20': '0x00000000'},
        },
        'main_stack_offsets': {
            'boot_structure': 'sp+0x04',
            'initial_callback_field': 'sp+0x04+0x18=sp+0x1c',
            'other_output_buffer': 'sp+0x30',
            'boot_structure_cleared_end_exclusive': 'sp+0x04+0x2c=sp+0x30',
        },
        'limits': [
            'The zero fields for status 2 rely on normal return from the audited 0x2300bed0 byte/word zeroing primitive; asynchronous writes are not covered.',
            'The saved IPL does not reveal which boot status occurs on the camera.',
            'The +4 callback invoked at 0x230002e8 and other callees before 0x23000494 may change memory; this is only an initial table. The 0x23000398 argument is the separate buffer at sp+0x30.',
            'No IPL, BootROM, NAND image, or camera was executed or read at runtime.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(anchors),
                      'nonzero_initial_statuses': [1]}))


if __name__ == '__main__':
    main()
