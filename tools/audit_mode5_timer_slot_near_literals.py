#!/usr/bin/env python3
"""Census near-literal A32 load + direct immediate STR forms for timer slot."""

import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


SLOT = 0xc14de46c
LOW, HIGH = 0xc14de400, 0xc14de48c


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    base = BASES['text']
    word_slots = [base + offset for offset in range(0, len(blob) - 3, 4)
                  if LOW <= struct.unpack_from('<I', blob, offset)[0] <= HIGH]
    refs = {}
    for slot in word_slots:
        # ARM A32 literal LDR can reach +/- 0xfff from PC+8.
        first = max(base, slot - 0x1008) & ~3
        end = min(base + len(blob), slot + 0x1000) & ~3
        for row in im.disasm(first, end):
            literal = row.get('literal', {}).get('u32')
            if row['mnemonic'] == 'ldr' and literal and LOW <= int(literal, 16) <= HIGH:
                refs[int(row['vma'], 16)] = row

    import capstone
    from capstone import arm

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    matches = []
    for address, row in sorted(refs.items()):
        literal = int(row['literal']['u32'], 16)
        loaded = next(md.disasm(im.read(address, 4), address)).operands[0].reg
        for candidate in range(address + 4, address + 0x44, 4):
            ins = next(md.disasm(im.read(candidate, 4), candidate), None)
            if not ins or not ins.mnemonic.startswith('str'):
                continue
            width = (1 if 'b' in ins.mnemonic[3:5] else
                     2 if 'h' in ins.mnemonic[3:5] else
                     8 if ins.mnemonic.startswith('strd') else 4)
            for op in ins.operands:
                if op.type != arm.ARM_OP_MEM or op.mem.base != loaded:
                    continue
                if op.mem.index != arm.ARM_REG_INVALID:
                    continue
                target = literal + op.mem.disp
                if target < SLOT + 4 and target + width > SLOT:
                    matches.append(dict(source=row, store=im.disasm(candidate, candidate + 4)[0],
                                        effective_address=f'0x{target:08x}', width=width))

    by_base = {}
    for row in refs.values():
        by_base[row['literal']['u32']] = by_base.get(row['literal']['u32'], 0) + 1
    assert len(word_slots) == 59, len(word_slots)
    assert len(refs) == 213, len(refs)
    assert by_base['0xc14de434'] == 103
    assert not matches, matches
    anchors = {}
    for address, expected in {
        0x4f00: ('ldr', 'ip, [pc, #0x1e8]', '0xc14de434'),
        0x4f0c: ('str', 'lr, [ip]', None),
        0x4f30: ('ldr', 'ip, [pc, #0x1b8]', '0xc14de434'),
        0x4f3c: ('str', 'lr, [ip]', None),
        0x54f0: ('ldr', 'r4, [pc, #0x308]', '0xc14de43c'),
        0x54fc: ('add', 'r5, r4, #0x30', None),
        0x5500: ('mov', 'r0, r5', None),
        0x5504: ('bl', '#0x5aac', None),
        0x5abc: ('stm', 'r0, {r3, ip}', None),
    }.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected[:2], (hex(address), row)
        if expected[2]:
            assert row['literal']['u32'] == expected[2]
        anchors[f'0x{address:08x}'] = row
    assert 0xc14de43c + 0x30 == SLOT
    assert im.u32(0x5af4) == 0x22810000

    evidence = {
        'scope': 'aligned exact words in canonical .text in near range; reachable A32 literal LDRs; following 16 aligned instructions direct STR* with same base register and immediate displacement overlapping target word, no interprocedural or computed-alias claim',
        'manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'near_range': [f'0x{LOW:08x}', f'0x{HIGH:08x}'],
        'target_slot': f'0x{SLOT:08x}',
        'literal_slots': [f'0x{x:08x}' for x in word_slots],
        'xref_count_by_base': by_base,
        'literal_loads': [refs[a] for a in sorted(refs)],
        'direct_same_register_immediate_store_matches': matches,
        'positive_control_computed_initializer': anchors,
        'limitations': ['scan permits register clobber and unreachable code; zero matches still only excludes this local syntax form',
                        'STM, ADD/SUB-derived bases, copy/range stores, BL/BLX callees, IRQ/DMA, runtime tables, IPL/BootROM remain out of scope'],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
