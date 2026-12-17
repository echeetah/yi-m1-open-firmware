#!/usr/bin/env python3
"""Whole-saved-section syntax census for three dialog RAM-address literals."""
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import arm

from trusted_image import BASES, Image, sha


GATES = (0xc09cd0a8, 0xc15579d8, 0xc15579dc)
EXPECTED_LITERAL_SITES = {
    0xc09cd0a8: ('0x001862b8',),
    0xc15579d8: ('0x0018627c',),
    0xc15579dc: ('0x00186284',),
}
EXPECTED_PC_LOADS = {
    0xc09cd0a8: (0x185f74, 0x186020),
    0xc15579d8: (0x185c3c, 0x185f84, 0x186338),
    0xc15579dc: (0x1859c4,),
}
KNOWN_STORES = (0x185a28, 0x185ce4, 0x1860c4, 0x18633c)


def fmt(x): return f'0x{x:08x}'


def main():
    out = Path(sys.argv[1])
    if out.exists(): raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    sites = {}
    for gate in GATES:
        needle = struct.pack('<I', gate)
        rows = []
        for section, data in im.blobs.items():
            cursor = 0
            while True:
                off = data.find(needle, cursor)
                if off < 0: break
                rows.append(dict(section=section, vma=fmt(BASES[section]+off),
                                 alignment=off % 4, bytes_hex=data[off:off+4].hex()))
                cursor = off+1
        assert tuple(r['vma'] for r in rows) == EXPECTED_LITERAL_SITES[gate], rows
        sites[fmt(gate)] = rows

    pc_loads = {fmt(gate): [] for gate in GATES}
    nearby = []
    wide = {'syntactic_movw': 0, 'syntactic_movt': 0,
            'target_halfword_hits': [], 'examples': []}
    halves = {part for gate in GATES for part in (gate & 0xffff, gate >> 16)}
    for n, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        at = BASES['text'] + n*4
        # A32 LDR Rd,[PC,+/-imm12] without register index; checks the saved
        # literal value even when a word in .text happens to resemble code.
        if (word & 0x0f7f0000) == 0x051f0000:
            lit = at+8+(word & 0xfff)*(1 if word & (1 << 23) else -1)
            try: value = im.u32(lit)
            except ValueError: value = None
            if value in GATES:
                pc_loads[fmt(value)].append(im.disasm(at, at+4)[0])
            if value is not None and any(abs(value-gate) <= 0x20 for gate in GATES):
                nearby.append(dict(pc=fmt(at), loaded=fmt(value), literal=fmt(lit),
                                   instruction=im.disasm(at, at+4)[0]))
        # Whole .text A32 MOVW/MOVT encoding class; decode individual matches
        # as evidence. A direct MOVW/MOVT construction of an exact gate would
        # require both its low and high 16-bit fragments somewhere in .text.
        kind = word & 0x0ff00000
        if kind in (0x03000000, 0x03400000):
            label = 'syntactic_movw' if kind == 0x03000000 else 'syntactic_movt'
            wide[label] += 1
            immediate = (((word >> 16) & 15) << 12) | (word & 0xfff)
            if immediate in halves:
                wide['target_halfword_hits'].append(dict(pc=fmt(at), kind=label,
                                                          immediate=f'0x{immediate:04x}',
                                                          instruction=im.disasm(at, at+4)[0]))
            if len(wide['examples']) < 4:
                wide['examples'].append(im.disasm(at, at+4)[0])
    assert {gate: tuple(int(r['vma'], 16) for r in rows)
            for gate, rows in pc_loads.items()} == {
                fmt(gate): pcs for gate, pcs in EXPECTED_PC_LOADS.items()}, pc_loads
    assert len(nearby) == 30, len(nearby)
    assert not wide['target_halfword_hits'], wide['target_halfword_hits']

    # A direct PC-relative immediate STR cannot span from the saved .text
    # location into c0/c1 RAM, but scan the requested syntactic class anyway.
    direct_pc_stores = []
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    for n, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        at = BASES['text']+n*4
        single = (word & 0x0c000000) == 0x04000000 and not word & (1 << 20)
        halfword = ((word >> 25) & 7) == 0 and (word & 0xf0) == 0xb0 and not word & (1 << 20)
        if not (single or halfword) or ((word >> 16) & 15) != 15:
            continue
        ins = next(md.disasm(blob[n*4:n*4+4], at), None)
        if not ins or not ins.mnemonic.startswith(('str', 'strb', 'strh')):
            continue
        if not any(op.type == arm.ARM_OP_MEM and op.mem.base == arm.ARM_REG_PC
                   and not op.mem.index for op in ins.operands):
            continue
        direct_pc_stores.append(im.disasm(at, at+4)[0])
    assert len(direct_pc_stores) == 234, len(direct_pc_stores)
    assert all(int(r['vma'], 16)+8+4095 < min(GATES) for r in direct_pc_stores)

    result = dict(scope='Full saved .text syntactic A32 literal/MOVW/MOVT/PC-store census and exact byte occurrences in .text/.rodata/.data; not interprocedural alias proof',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  gates=[fmt(g) for g in GATES],
                  exact_gate_address_occurrences=sites,
                  exact_gate_pc_literal_loads=pc_loads,
                  nearby_0x20_pc_literal_loads=nearby,
                  wide_immediate_census=wide,
                  pc_relative_immediate_str_count=len(direct_pc_stores),
                  pc_relative_immediate_str_gate_hits=[],
                  known_alias_store_positive_controls=[im.disasm(at,at+4)[0] for at in KNOWN_STORES],
                  corrected_reader=im.disasm(0x18611c,0x186130),
                  limitations=['MOVW/MOVT negative result concerns exact address halves, not arithmetic from nearby constants',
                               'PC-literal scan omits register-indexed PC loads and Thumb',
                               'Known stores use aliases; their caller gates are not reconstructed here',
                               'Values and code outside canonical saved sections, computed/stack/RAM pointers, BLX and DMA remain open'])
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{sum(map(len,pc_loads.values()))} exact loads, {len(nearby)} near loads, {wide["syntactic_movw"]}/{wide["syntactic_movt"]} MOVW/MOVT encodings, {len(direct_pc_stores)} PC stores')


if __name__ == '__main__': main()
