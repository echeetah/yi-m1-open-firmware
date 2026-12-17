#!/usr/bin/env python3
"""Bounded, read-only A32 may-alias scout for 0x10070/71 receive filters.

This deliberately reports candidates, not a whole-program writer census.
Linear windows cross control-flow joins and calls, so candidates require review.
"""
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import arm

from trusted_image import BASES, Image, sha


TARGETS = (0xc14c7e62, 0xc14c7e63)
SEARCH_BEFORE = 0x1000
SEARCH_AFTER = 0x10
WINDOW = 0x180
MAX_VALUES = 24


def width_of(ins):
    m = ins.mnemonic
    if m.startswith('strb'): return 1
    if m.startswith('strh'): return 2
    if m.startswith('strd'): return 8
    if m.startswith('str'): return 4
    return 0


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    base = BASES['text']
    receiver = im.disasm(0x25314, 0x25320)
    assert (receiver[0]['mnemonic'], receiver[0]['literal']['u32']) == ('ldrne', '0xc14c7df2')
    assert (receiver[2]['mnemonic'], receiver[2]['operands']) == ('ldrbne', 'r0, [r1, r0]')
    assert TARGETS == (0xc14c7df2+0x70, 0xc14c7df2+0x71)
    index_anchors = {
        0x15d88: ('ldr', 'r0, [pc, #0x224]', '0xc159c8fc'),
        0x15d8c: ('ldr', 'sb, [r0]', None),
        0x15db0: ('ldr', 'r0, [pc, #0x1ec]', '0xc14c7b07'),
        0x15db8: ('strb', 'r1, [r0, sb]', None),
        0x30a120: ('ldr', 'r5, [pc, #0xa04]', '0xc159c8fc'),
        0x30a130: ('mov', 'r4, #0', None),
        0x30a13c: ('str', 'r4, [r5]', None),
        0x30a770: ('ldr', 'r4, [pc, #0x3b4]', '0xc159c8fc'),
        0x30a7f4: ('ldr', 'r0, [r4]', None),
        0x30a7f8: ('bl', '#0x30ab68', None),
        0x30a800: ('str', 'r0, [r4]', None),
        0x30ab68: ('add', 'r0, r0, #1', None),
        0x30ab6c: ('cmp', 'r0, #3', None),
    }
    index_rows = []
    for address, (mnemonic, operands, literal) in index_anchors.items():
        row = im.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal: assert row['literal']['u32'] == literal, row
        index_rows.append(row)
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True

    def decode(at):
        return next(md.disasm(blob[at-base:at-base+4], at), None)

    seeds = []
    all_ldr = 0
    for off, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        at = base + off*4
        lit = at+8+(word & 0xfff)*(1 if word & (1 << 23) else -1)
        try: value = im.u32(lit)
        except ValueError: continue
        all_ldr += 1
        if not any(target-SEARCH_BEFORE <= value <= target+SEARCH_AFTER for target in TARGETS):
            continue
        ins = decode(at)
        if ins and ins.id == arm.ARM_INS_LDR and ins.operands[0].type == arm.ARM_OP_REG:
            seeds.append((at, lit, value, ins.operands[0].reg))

    exact = {}
    for target in TARGETS:
        matches = []
        needle = struct.pack('<I', target)
        for section, data in im.blobs.items():
            cursor = 0
            while True:
                offset = data.find(needle, cursor)
                if offset < 0: break
                matches.append(dict(section=section, address=f'0x{BASES[section]+offset:08x}'))
                cursor = offset+1
        exact[f'0x{target:08x}'] = matches

    candidates = {}
    indexed = {}
    visited = 0
    capped = []
    for seed, literal, value, reg in seeds:
        aliases = {reg: {value}}
        for at in range(seed+4, min(seed+WINDOW, base+len(blob)), 4):
            if not aliases: break
            ins = decode(at)
            if not ins: continue
            visited += 1
            width = width_of(ins)
            if width:
                for op in ins.operands:
                    if op.type != arm.ARM_OP_MEM: continue
                    for address in aliases.get(op.mem.base, ()):
                        effective = (address+op.mem.disp) & 0xffffffff
                        if op.mem.index:
                            if any(abs(effective-target) < 0x1000 for target in TARGETS):
                                indexed[(seed, at, effective)] = dict(seed=f'0x{seed:08x}', loaded=f'0x{value:08x}', store=im.disasm(at,at+4)[0], base_plus_disp=f'0x{effective:08x}', limit='Register index unresolved')
                            continue
                        hit = [t for t in TARGETS if effective <= t < effective+width]
                        if hit:
                            candidates[(seed, at, effective)] = dict(seed=f'0x{seed:08x}', literal=f'0x{literal:08x}', loaded=f'0x{value:08x}', store=im.disasm(at,at+4)[0], effective=f'0x{effective:08x}', targets=[f'0x{t:08x}' for t in hit])

            old = {r: set(values) for r, values in aliases.items()}
            _, writes = ins.regs_access()
            conditional = ins.cc != arm.ARM_CC_AL
            if not conditional:
                for dst in writes: aliases.pop(dst, None)
            if ins.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX):
                continue  # Retain across calls as may-aliases; no callee is analysed.
            ops = ins.operands
            if not ops or ops[0].type != arm.ARM_OP_REG: continue
            dst = ops[0].reg
            new = set()
            if ins.id == arm.ARM_INS_LDR and len(ops) > 1 and ops[1].type == arm.ARM_OP_MEM:
                mem = ops[1].mem
                if mem.base == arm.ARM_REG_PC and not mem.index:
                    try:
                        val = im.u32(at+8+mem.disp)
                        if any(abs(val-t) <= SEARCH_BEFORE for t in TARGETS): new.add(val)
                    except ValueError: pass
            elif ins.id == arm.ARM_INS_MOV and len(ops) > 1:
                if ops[1].type == arm.ARM_OP_REG: new.update(old.get(ops[1].reg, ()))
            elif ins.id in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(ops) > 2:
                left = old.get(ops[1].reg, ()) if ops[1].type == arm.ARM_OP_REG else ()
                right = ({ops[2].imm} if ops[2].type == arm.ARM_OP_IMM else old.get(ops[2].reg, ()) if ops[2].type == arm.ARM_OP_REG else ())
                for x in left:
                    for y in right:
                        val = (x+y if ins.id == arm.ARM_INS_ADD else x-y) & 0xffffffff
                        if any(abs(val-t) <= SEARCH_BEFORE for t in TARGETS): new.add(val)
            if new:
                if conditional: new.update(old.get(dst, ()))
                aliases[dst] = new
            if any(len(values) > MAX_VALUES for values in aliases.values()):
                capped.append(f'0x{seed:08x}')
                break
            if ins.id == arm.ARM_INS_BX and ins.cc == arm.ARM_CC_AL:
                break

    rows = [candidates[k] for k in sorted(candidates)]
    indexed_rows = [indexed[k] for k in sorted(indexed)]
    result = dict(scope='Aligned A32 PC-relative literal LDRs with value in [target-0x1000,target+0x10], forward linear may-alias window 0x180 bytes. Not a whole-program writer proof.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  targets=[f'0x{x:08x}' for x in TARGETS],
                  calibration={'receiver_reader': receiver, 'startup_clear': im.disasm(0x2068,0x2070),
                               'bounded_index_example': im.disasm(0x54928,0x54978)+im.disasm(0xe1914,0xe1920),
                               'byte_index_examples': im.disasm(0x90c44,0x90c6c)+im.disasm(0x953b0,0x953c4),
                               'unresolved_sb_global_index': index_rows},
                  exact_address_bytes=exact,
                  all_pc_literal_ldr_candidates=all_ldr,
                  nearby_literal_loads=len(seeds),
                  followed_instructions=visited,
                  capped_seeds=capped,
                  exact_base_offset_store_candidates=rows,
                  register_indexed_store_candidates=indexed_rows,
                  limitations=['No stack/parameter/heap/RAM pointer provenance', 'No callees or BLX targets', 'No control-flow or runtime reachability', 'No large copy or DMA effects', 'No dynamic register-index range proof', 'Canonical saved sections only'])
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(seeds)} seeds, {visited} decoded followups, {len(rows)} exact may-alias candidates, {len(indexed_rows)} indexed candidates')


if __name__ == '__main__': main()
