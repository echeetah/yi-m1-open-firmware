#!/usr/bin/env python3
"""Read-only IPL branch evidence for the boot callback's NAND-read buffer."""

import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone


ROOT = Path(__file__).resolve().parents[2]
IPL = ROOT / 'agent-tasks/work/unpack_original/firmware.bin.2.IPL'
EXPECTED_IPL_SHA256 = '3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4'
VMA_BASE = 0x23000000
RAW_BIAS = 0x4000

ARM = {
    0x230002b8: ('mov', 'r1, sp'),
    0x230002bc: ('mov', 'r0, r6'),
    0x230002c0: ('bl', '#0x23002884'),
    0x2300041c: ('bl', '#0x2300027c'),
    0x23000488: ('ldr', 'r5, [pc, #0x100]'),
    0x2300048c: ('ldr', 'r1, [sp, #0x1c]'),
    0x23000490: ('mov', 'r0, r5'),
    0x23000494: ('blx', 'r1'),
    0x2300049c: ('bl', '#0x2300283c'),
    0x230004c8: ('bl', '#0x230000cc'),
    0x23002888: ('mov', 'r4, r0'),
    0x2300288c: ('mov', 'r5, r1'),
    0x230028f0: ('ldr', 'r2, [r5]'),
    0x230028f4: ('str', 'r2, [r4]'),
    0x23002904: ('beq', '#0x23002964'),
    0x23002974: ('ldr', 'r2, [pc, #0xb0]'),
    0x23002978: ('str', 'r2, [r4, #0x18]'),
    0x2300297c: ('ldr', 'r2, [pc, #0xac]'),
    0x23002980: ('str', 'r2, [r4, #0x20]'),
    0x23003a80: ('ldr', 'ip, [r0, #0x20]'),
    0x23003a88: ('blx', 'ip'),
    0x2300432c: ('push', '{r4, r5, r6, lr}'),
    0x23004330: ('mov', 'r5, r0'),
    0x23004334: ('mov', 'r6, r1'),
    0x23004338: ('mov', 'r4, r2'),
    0x2300433c: ('cmp', 'r4, #0'),
    0x23004344: ('add', 'r4, r4, #0x40000000'),
    0x2300434c: ('mov', 'r3, r4'),
    0x23004350: ('mov', 'r2, r6'),
    0x23004354: ('mov', 'r1, r5'),
    0x23004358: ('mov', 'r0, #0'),
    0x2300435c: ('blx', '#0x23009766'),
    0x2300437c: ('push', '{r4, r5, lr}'),
    0x23004380: ('mov', 'r5, r0'),
    0x23004388: ('bl', '#0x23004808'),
    0x2300438c: ('mov', 'r3, r5'),
    0x23004390: ('mov', 'r2, #2'),
    0x23004394: ('mov', 'r1, #0'),
    0x23004398: ('mov', 'r0, r1'),
    0x2300439c: ('blx', '#0x23009766'),
}

THUMB = {
    0x23009766: ('push', '{r4, r5, r6, r7, lr}'),
    0x23009770: ('str', 'r3, [sp, #0xc]'),
    0x23009774: ('ldr', 'r0, [sp, #0xc]'),
    0x23009776: ('bl', '#0x23004ec0'),
    0x2300978c: ('ldr', 'r2, [sp, #0xc]'),
    0x23009792: ('bl', '#0x230095aa'),
    0x230097a8: ('ldr', 'r5, [sp, #0xc]'),
    0x230097aa: ('str', 'r5, [r4, #8]'),
    0x230097b8: ('bl', '#0x23008b32'),
    0x230097c6: ('ldr', 'r5, [r4, #8]'),
    0x230097ca: ('lsls', 'r1, r1, #9'),
    0x230097ce: ('str', 'r5, [r4, #8]'),
    0x23009acc: ('add', 'r3, sp, #4'),
    0x23009ad2: ('movs', 'r0, #0'),
    0x23009ad4: ('bl', '#0x23009766'),
    0x23009ae2: ('add', 'r3, sp, #4'),
    0x23009ae8: ('adds', 'r0, r2, #0'),
    0x23009aea: ('bl', '#0x23009766'),
}


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def raw_offset(vma):
    result = RAW_BIAS + vma - VMA_BASE
    assert 0 <= result < 0x20000
    return result


def decode(blob, md, vma, expected):
    off = raw_offset(vma)
    ins = next(md.disasm(blob[off:off + 4], vma), None)
    assert ins is not None
    assert (ins.mnemonic, ins.op_str) == expected, (hex(vma), ins.mnemonic, ins.op_str, expected)
    return {'vma': f'0x{vma:08x}', 'raw_offset': f'0x{off:05x}',
            'bytes_hex': blob[off:off + ins.size].hex(),
            'mnemonic': ins.mnemonic, 'operands': ins.op_str}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    blob = IPL.read_bytes()
    assert len(blob) == 131072 and sha(blob) == EXPECTED_IPL_SHA256
    arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    rows = {f'0x{a:08x}': decode(blob, arm, a, expected)
            for a, expected in ARM.items()}
    rows.update({f'0x{a:08x}': decode(blob, thumb, a, expected)
                 for a, expected in THUMB.items()})
    callback_ptr_slot = 0x23002974 + 8 + 0xb0
    loader_ptr_slot = 0x2300297c + 8 + 0xac
    scratch_ptr_slot = 0x23000488 + 8 + 0x100
    callback = struct.unpack_from('<I', blob, raw_offset(callback_ptr_slot))[0]
    loader_callback = struct.unpack_from('<I', blob, raw_offset(loader_ptr_slot))[0]
    scratch = struct.unpack_from('<I', blob, raw_offset(scratch_ptr_slot))[0]
    assert callback == 0x2300437c and loader_callback == 0x2300432c
    assert scratch == 0x2300f700
    assert scratch != 0x5ffe0000

    direct_calls = []
    for mode, step, label in ((capstone.CS_MODE_ARM, 4, 'arm'),
                              (capstone.CS_MODE_THUMB, 2, 'thumb')):
        md = capstone.Cs(capstone.CS_ARCH_ARM, mode)
        for off in range(0x4000, 0x11800, step):
            vma = VMA_BASE + off - RAW_BIAS
            ins = next(md.disasm(blob[off:off + 4], vma), None)
            if ins and ins.mnemonic.startswith('bl') and ins.op_str == '#0x23009766':
                direct_calls.append({'vma': f'0x{vma:08x}', 'raw_offset': f'0x{off:05x}',
                                     'mode': label, 'mnemonic': ins.mnemonic,
                                     'bytes_hex': blob[off:off + ins.size].hex()})
    direct_calls.sort(key=lambda x: x['vma'])
    assert [x['vma'] for x in direct_calls] == [
        '0x2300435c', '0x2300439c', '0x23009ad4', '0x23009aea']
    evidence = {
        'scope': 'IPL main-entry boot-status=1 callback selection and immediate NAND-read arguments; not a complete IPL or BootROM write census',
        'ipl_sha256': sha(blob),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'asserted_instruction_count': len(ARM) + len(THUMB),
        'anchors': rows,
        'callback_pointer_literal': {'slot': f'0x{callback_ptr_slot:08x}', 'value': f'0x{callback:08x}'},
        'section_loader_callback_literal': {'slot': f'0x{loader_ptr_slot:08x}', 'value': f'0x{loader_callback:08x}'},
        'scratch_pointer_literal': {'slot': f'0x{scratch_ptr_slot:08x}', 'value': f'0x{scratch:08x}'},
        'aligned_direct_calls_to_23009766': direct_calls,
        'deduction': 'the four aligned direct calls are a section-loader callback with caller-supplied target, a boot-status=1 scratch read to 2300f700, and two Thumb reads to sp+4; none is a direct literal shadow destination',
        'limits': [
            'Boot-status=1 is a selected static branch, not a measured startup state.',
            'The callback may have nested hardware effects; this proves its immediate read buffer, not absence of all writes to 5ffe0000.',
            'The aligned branch scan is not a complete CFG or census of indirect calls; the section-loader callback target remains caller supplied.',
            'BootROM, other IPL routines, DMA, partition reads and later code could still fill the shadow.',
            'No NAND contents or live RAM were observed.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(ARM) + len(THUMB),
                      'callback': f'0x{callback:08x}', 'buffer': f'0x{scratch:08x}',
                      'direct_calls': len(direct_calls)}))


if __name__ == '__main__':
    main()
