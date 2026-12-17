#!/usr/bin/env python3
"""Conservative long-window A32 literal-alias scout for three dialog gates.

This is a candidate search, not a whole-program proof: linear windows ignore
control flow and do not follow stack spills, table indirection or call effects.
"""
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import arm

from trusted_image import BASES, Image, sha


TARGETS = (0xc09cd0a8, 0xc15579dc, 0xc15579d8)
KNOWN = {0x185a28, 0x185ce4, 0x1860c4, 0x18633c}
NEAR = 0x2000
WINDOW = 0x1000
RETAIN = 0x4000
MAX_VALUES_PER_REGISTER = 32


def overlaps(address, width):
    return [t for t in TARGETS if address < t + 4 and t < address + width]


def near(address):
    return any(abs(address-t) <= RETAIN for t in TARGETS)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    literals = []
    for off, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        at = BASES['text'] + off*4
        lit = at+8+(word & 0xfff)*(1 if word & (1 << 23) else -1)
        try:
            value = im.u32(lit)
        except ValueError:
            continue
        if not any(abs(value-t) <= NEAR for t in TARGETS):
            continue
        ins = next(md.disasm(blob[off*4:off*4+4], at), None)
        if ins and ins.id == arm.ARM_INS_LDR and ins.operands[0].type == arm.ARM_OP_REG:
            literals.append((at, lit, value, ins.operands[0].reg))
    candidates = {}
    visited = 0
    capped_seeds = []
    for seed, lit, value, reg in literals:
        aliases = {reg: {value}}
        end = min(seed+WINDOW, BASES['text']+len(blob))
        for at in range(seed+4, end, 4):
            if not aliases:
                break
            ins = next(md.disasm(im.read(at, 4), at), None)
            if ins is None:
                continue
            visited += 1
            ops = ins.operands
            if ins.mnemonic.startswith('str'):
                width = 1 if ins.mnemonic.startswith('strb') else 2 if ins.mnemonic.startswith('strh') else 8 if ins.mnemonic.startswith('strd') else 4
                for op in ops:
                    if op.type != arm.ARM_OP_MEM or op.mem.index:
                        continue
                    for base in aliases.get(op.mem.base, ()):
                        eff = (base + op.mem.disp) & 0xffffffff
                        hits = overlaps(eff, width)
                        if hits:
                            candidates[(seed, at, eff)] = dict(seed=f'0x{seed:08x}',
                                literal=f'0x{lit:08x}', loaded=f'0x{value:08x}',
                                store=im.disasm(at, at+4)[0],
                                computed=f'0x{eff:08x}',
                                targets=[f'0x{x:08x}' for x in hits])
            old = {r: set(v) for r, v in aliases.items()}
            _, writes = ins.regs_access()
            conditional = ins.cc != arm.ARM_CC_AL
            for dst in writes:
                if dst not in aliases:
                    continue
                if conditional:
                    continue  # old value may survive this condition
                aliases.pop(dst, None)
            if ins.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX):
                # Do not apply an ABI clobber here. 0x1863e8 is a direct leaf
                # that uses and preserves ip; its caller 0x1859fc then stores
                # via ip at 0x185a28. Generic clobbering loses a known writer.
                # Retaining aliases across other callees is a deliberate
                # over-approximation, never proof of call-site reachability.
                continue
            if not ops or ops[0].type != arm.ARM_OP_REG:
                continue
            dst = ops[0].reg
            new = set()
            if ins.id == arm.ARM_INS_LDR and len(ops) > 1 and ops[1].type == arm.ARM_OP_MEM:
                mem = ops[1].mem
                if mem.base == arm.ARM_REG_PC and not mem.index:
                    address = at + 8 + mem.disp
                    try:
                        value_at_literal = im.u32(address)
                        if near(value_at_literal): new.add(value_at_literal)
                    except ValueError: pass
            elif ins.id == arm.ARM_INS_MOV and len(ops) > 1:
                if ops[1].type == arm.ARM_OP_IMM:
                    value_at_move = ops[1].imm & 0xffffffff
                    if near(value_at_move): new.add(value_at_move)
                elif ops[1].type == arm.ARM_OP_REG:
                    new.update(old.get(ops[1].reg, ()))
            elif ins.id in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(ops) > 2:
                left = {at+8} if ops[1].type == arm.ARM_OP_REG and ops[1].reg == arm.ARM_REG_PC else old.get(ops[1].reg, ()) if ops[1].type == arm.ARM_OP_REG else ()
                right = ({ops[2].imm} if ops[2].type == arm.ARM_OP_IMM else
                         old.get(ops[2].reg, ()) if ops[2].type == arm.ARM_OP_REG else ())
                for x in left:
                    for y in right:
                        computed = (x+y if ins.id == arm.ARM_INS_ADD else x-y) & 0xffffffff
                        if near(computed): new.add(computed)
            if new:
                if conditional:
                    new.update(old.get(dst, ()))
                aliases[dst] = new
            if any(len(values) > MAX_VALUES_PER_REGISTER for values in aliases.values()):
                capped_seeds.append(f'0x{seed:08x}')
                break
            # Stop at definite function return; linear scan otherwise deliberately
            # admits unreachable sites as candidates rather than claiming reachability.
            if ins.id == arm.ARM_INS_BX and ins.cc == arm.ARM_CC_AL:
                break
    stores = sorted({int(c['store']['vma'],16) for c in candidates.values()})
    assert KNOWN <= set(stores), [hex(x) for x in stores]
    direct_pc_stores = []
    direct_pc_gate_hits = []
    for off, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        single = (word & 0x0c000000) == 0x04000000 and not word & (1 << 20)
        halfword = ((word >> 25) & 7) == 0 and (word & 0xf0) == 0xb0 and not word & (1 << 20)
        if not (single or halfword) or ((word >> 16) & 15) != 15:
            continue
        at = BASES['text']+off*4
        ins = next(md.disasm(blob[off*4:off*4+4], at), None)
        if not ins or not ins.mnemonic.startswith(('str', 'strb', 'strh')):
            continue
        for op in ins.operands:
            if op.type != arm.ARM_OP_MEM or op.mem.base != arm.ARM_REG_PC or op.mem.index:
                continue
            width = 1 if ins.mnemonic.startswith('strb') else 2 if ins.mnemonic.startswith('strh') else 4
            eff = (at+8+op.mem.disp) & 0xffffffff
            row = {'instruction': im.disasm(at,at+4)[0], 'effective': f'0x{eff:08x}', 'width': width}
            direct_pc_stores.append(row)
            if overlaps(eff,width): direct_pc_gate_hits.append(row)
    assert not direct_pc_gate_hits, direct_pc_gate_hits
    exact = {}
    for target in TARGETS:
        needle = struct.pack('<I', target)
        hits = []
        for name, b in im.blobs.items():
            pos = 0
            while True:
                pos = b.find(needle, pos)
                if pos < 0: break
                hits.append({'section': name, 'vma': f'0x{BASES[name]+pos:08x}',
                             'alignment': pos % 4})
                pos += 1
        exact[f'0x{target:08x}'] = hits
    assert [x['vma'] for x in exact['0xc09cd0a8']] == ['0x001862b8']
    assert [x['vma'] for x in exact['0xc15579dc']] == ['0x00186284']
    assert [x['vma'] for x in exact['0xc15579d8']] == ['0x0018627c']
    result = {
        'scope': 'Every aligned A32 PC-literal LDR within ±0x2000 of three gates, followed linearly up to 0x1000 bytes with explicit register-overwrite handling; only aliases within ±0x4000 retained; seeds with >32 values per register stop and are reported; call effects retained as may-aliases. Candidate scout, NOT full interprocedural writer census',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'near_literal_loads': len(literals),
        'decoded_followup_instructions': visited,
        'capped_seeds': capped_seeds,
        'direct_pc_relative_store_count': len(direct_pc_stores),
        'direct_pc_relative_gate_hits': direct_pc_gate_hits,
        'exact_byte_occurrences_all_three_sections': exact,
        'candidate_stores': [candidates[k] for k in sorted(candidates)],
        'unique_candidate_store_vmas': [f'0x{x:08x}' for x in stores],
        'known_positive_controls': [im.disasm(x,x+4)[0] for x in sorted(KNOWN)],
        'writer_windows': {
            'c15579dc_reset': im.disasm(0x1859bc, 0x185a30) + im.disasm(0x1863e8, 0x1863f4),
            'c15579dc_set_and_lifecycle': im.disasm(0x185be8, 0x185d18),
            'c09cd0a8_widget_choice': im.disasm(0x186000, 0x1860dc) + im.disasm(0xff27c, 0xff288),
            'c15579d8_screen_entry': im.disasm(0x1862fc, 0x18634c),
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(literals)} readers, {visited} followup instructions, {len(candidates)} candidates, {len(stores)} stores')


if __name__ == '__main__':
    main()
