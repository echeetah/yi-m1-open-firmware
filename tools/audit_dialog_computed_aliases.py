#!/usr/bin/env python3
"""Bounded over-approximation of computed aliases for three dialog RAM gates.

This is a candidate search, not an interprocedural or path-sensitive proof.
"""
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import arm

from trusted_image import BASES, Image, sha


TARGETS = (0xc09cd0a8, 0xc15579dc, 0xc15579d8)
KNOWN_STORES = {0x185a28, 0x185ce4, 0x1860c4, 0x18633c}
NEAR = 0x2000
WINDOW = 0x400


def close(value):
    return any(abs(value - t) <= NEAR for t in TARGETS)


def add_alias(aliases, reg, value):
    if close(value):
        aliases.setdefault(reg, set()).add(value & 0xffffffff)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    readers = []
    movw_movt = []
    for off in range(0, len(blob)-3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        addr = BASES['text']+off
        typ = word & 0x0ff00000
        if typ in (0x03000000, 0x03400000):
            ins = next(md.disasm(blob[off:off+4], addr), None)
            if ins and ins.mnemonic.startswith(('movw','movt')):
                imm = ((word >> 4) & 0xf000) | (word & 0xfff)
                movw_movt.append((addr, 'movw' if ins.mnemonic.startswith('movw') else 'movt', imm))
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        literal = addr+8+(word & 0xfff)*(1 if word & (1 << 23) else -1)
        try:
            value = im.u32(literal)
        except ValueError:
            continue
        if not close(value):
            continue
        ins = next(md.disasm(blob[off:off+4], addr), None)
        if ins and ins.id == arm.ARM_INS_LDR and ins.operands and ins.operands[0].type == arm.ARM_OP_REG:
            readers.append((addr, literal, value, ins.operands[0].reg))
    candidates = {}
    for addr, literal, value, reg in readers:
        aliases = {reg: {value}}
        end = min(addr+WINDOW, BASES['text']+len(blob))
        for at in range(addr+4, end, 4):
            ins = next(md.disasm(im.read(at, 4), at), None)
            if not ins:
                continue
            ops = ins.operands
            # Keep previous aliases across branches/calls: this deliberately over-approximates.
            if ins.id in (arm.ARM_INS_MOV, arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(ops) >= 2 and ops[0].type == arm.ARM_OP_REG:
                dst = ops[0].reg
                src = ops[1].reg if ops[1].type == arm.ARM_OP_REG else None
                if src in aliases:
                    if ins.id == arm.ARM_INS_MOV:
                        for v in aliases[src]: add_alias(aliases, dst, v)
                    elif len(ops) >= 3 and ops[2].type == arm.ARM_OP_IMM:
                        for v in tuple(aliases[src]):
                            n = ops[2].imm
                            add_alias(aliases, dst, v+n if ins.id == arm.ARM_INS_ADD else v-n)
            if not ins.mnemonic.startswith(('str','stm')):
                continue
            mems = [op.mem for op in ops if op.type == arm.ARM_OP_MEM]
            options = []
            if mems and not mems[0].index and mems[0].base in aliases:
                width = 1 if ins.mnemonic.startswith('strb') else 2 if ins.mnemonic.startswith('strh') else 8 if ins.mnemonic.startswith('strd') else 4
                for v in aliases[mems[0].base]: options.append((v+mems[0].disp,width))
            elif ins.mnemonic.startswith('stm') and ops and ops[0].type == arm.ARM_OP_REG and ops[0].reg in aliases:
                count = sum(op.type == arm.ARM_OP_REG for op in ops[1:])
                for v in aliases[ops[0].reg]: options.append((v,4*count))
            for eff,width in options:
                hits = [t for t in TARGETS if eff < t+4 and t < eff+width]
                if not hits:
                    continue
                key = (addr,at,eff,width)
                candidates[key] = {'reader_vma':f'0x{addr:08x}',
                                   'reader_literal_vma':f'0x{literal:08x}',
                                   'reader_value':f'0x{value:08x}',
                                   'store_vma':f'0x{at:08x}',
                                   'effective_if_alias_survives':f'0x{eff:08x}',
                                   'width':width,
                                   'overlapping_gates':[f'0x{t:08x}' for t in hits]}
    stores = {int(x['store_vma'],16) for x in candidates.values()}
    assert KNOWN_STORES <= stores, sorted(hex(x) for x in stores)
    exact_components = []
    for addr,typ,imm in movw_movt:
        if (typ == 'movw' and imm in (0xd0a8,0x79dc,0x79d8)) or (typ == 'movt' and imm in (0xc09c,0xc155)):
            exact_components.append(im.disasm(addr,addr+4)[0])
    assert any(addr == 0xa0a74 and typ == 'movw' and imm == 0x400 for addr,typ,imm in movw_movt)
    for at, expected in ((0x178210,0xc1448460),(0x17cca8,0xc144b970),(0x186310,0xc09ccc4c)):
        assert im.disasm(at,at+4)[0]['literal']['u32'] == f'0x{expected:08x}'
    assert im.disasm(0x186200,0x186204)[0]['operands'] == 'r0, sp, #0x18'
    result = {'scope':'All aligned A32 text words for MOVW/MOVT components; PC-relative LDR readers within ±0x2000 of three gates, followed for 0x400 bytes through MOV/ADD/SUB immediate aliases and STR/STM; branch reachability and register clobbers ignored; candidate over-approximation, NOT a full writer census',
              'manifest_sha256':sha((im.directory/'MANIFEST.json').read_bytes()),
              'tool_sha256':sha(Path(__file__).read_bytes()),
              'readers_examined':len(readers),
              'movw_movt_decoded_count':len(movw_movt),
              'movw_positive_control':im.disasm(0xa0a74,0xa0a78)[0],
              'exact_gate_movw_movt_components':exact_components,
              'candidates':[candidates[k] for k in sorted(candidates)],
              'unique_candidate_stores':[f'0x{x:08x}' for x in sorted(stores)],
              'known_positive_stores':[im.disasm(x,x+4)[0] for x in sorted(KNOWN_STORES)],
              'false_positive_redefinitions': {'0x00178238':im.disasm(0x178210,0x17823c),
                                               '0x0017ccb8':im.disasm(0x17cca8,0x17ccbc),
                                               '0x00186204':im.disasm(0x1861fc,0x186208),
                                               '0x00186314':im.disasm(0x18630c,0x186318)}}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(readers)} readers, {len(movw_movt)} MOVW/MOVT decodes, {len(candidates)} alias candidates, {len(stores)} store VMAs')


if __name__ == '__main__':
    main()
