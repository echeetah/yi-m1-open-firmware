#!/usr/bin/env python3
"""Conservative same-register near-literal store candidates for dialog gates.

This intentionally over-approximates control flow and register lifetimes. It is
not a proof that each candidate executes, nor a full computed-address census.
"""
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone import arm

from trusted_image import BASES, Image, sha


TARGETS = (0xc09cd0a8, 0xc15579d8, 0xc15579dc)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    readers = []
    for off in range(0, len(blob) - 3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        addr = BASES['text'] + off
        literal = addr + 8 + (word & 0xfff) * (1 if word & (1 << 23) else -1)
        try:
            value = im.u32(literal)
        except ValueError:
            continue
        if not any(abs(value - target) <= 0x1000 for target in TARGETS):
            continue
        instruction = next(md.disasm(blob[off:off + 4], addr), None)
        if not instruction or len(instruction.operands) < 2:
            continue
        reg = instruction.operands[0].reg
        readers.append((addr, literal, value, reg))
    candidates = []
    for addr, literal, value, reg in readers:
        end = min(addr + 0x400, BASES['text'] + len(blob))
        for at in range(addr + 4, end, 4):
            ins = next(md.disasm(im.read(at, 4), at), None)
            if not ins or not (ins.mnemonic.startswith('str') or ins.mnemonic.startswith('stm')):
                continue
            mems = [op.mem for op in ins.operands if op.type == arm.ARM_OP_MEM]
            if not mems or mems[0].base != reg:
                continue
            mem = mems[0]
            if mem.index:
                continue
            effective = value + mem.disp
            width = 1 if ins.mnemonic.startswith('strb') else 2 if ins.mnemonic.startswith('strh') else 8 if ins.mnemonic.startswith('strd') else 4
            hits = [f'0x{t:08x}' for t in TARGETS if effective < t + 4 and t < effective + width]
            if hits:
                candidates.append({'reader': im.disasm(addr, addr + 4)[0],
                                   'literal': im.span(literal, 4) | {'u32': f'0x{value:08x}'},
                                   'store': im.disasm(at, at + 4)[0],
                                   'effective_if_register_preserved': f'0x{effective:08x}',
                                   'overlapping_gates': hits})
    stores = sorted({r['store']['vma'] for r in candidates})
    assert {'0x00185a28', '0x00185ce4', '0x001860c4', '0x0018633c'} <= set(stores), stores
    result = {'scope': 'A32 PC-relative word-LDR literals within ±0x1000 of each gate; same register as store base within 0x400 subsequent bytes; branches and clobbers ignored (candidate over-approximation); computed ADD/MOVW/indirect/bulk not covered',
              'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
              'tool_sha256': sha(Path(__file__).read_bytes()),
              'readers_examined': len(readers),
              'candidates': candidates,
              'unique_candidate_store_vmas': stores}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(readers)} readers, {len(candidates)} candidates, {len(stores)} unique store VMAs')


if __name__ == '__main__':
    main()
