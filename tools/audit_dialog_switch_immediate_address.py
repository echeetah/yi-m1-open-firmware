#!/usr/bin/env python3
"""Read-only census of two simple computed-address forms into 2f6b60 body."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


START, END = 0x002f6b60, 0x002f6db4


def ror32(value, bits):
    return ((value >> bits) | (value << (32 - bits))) & 0xffffffff if bits else value


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    blob = im.blobs['text']
    mov_candidates = []
    pc_immediate_candidates = []
    mov_control = []
    pc_control = []
    decoded_counts = dict(movw=0, movt=0, pc_add=0, pc_sub=0)
    for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob) & ~3])):
        pc = BASES['text'] + index * 4
        # ARM A32 MOVW/MOVT immediate; imm16 = imm4:imm12.
        cls = word & 0x0ff00000
        if cls in (0x03000000, 0x03400000):
            ins = im.disasm(pc, pc + 4)[0]
            family = 'movw' if cls == 0x03000000 else 'movt'
            if ins['mnemonic'].startswith(family):
                decoded_counts[family] += 1
                imm = ((word >> 4) & 0xf000) | (word & 0x0fff)
                if len(mov_control) < 4:
                    mov_control.append(dict(instruction=ins, immediate=f'0x{imm:04x}'))
                if (family == 'movw' and (START & 0xffff) <= imm < (END & 0xffff)) or (family == 'movt' and imm == START >> 16):
                    mov_candidates.append(dict(instruction=ins, immediate=f'0x{imm:04x}', family=family))
        # A32 data-processing immediate with PC base and ADD/SUB opcode.
        if word & 0x0e000000 != 0x02000000 or (word >> 16) & 15 != 15:
            continue
        opcode = (word >> 21) & 15
        if opcode not in (2, 4):
            continue
        ins = im.disasm(pc, pc + 4)[0]
        if not (ins['mnemonic'].startswith('add') or ins['mnemonic'].startswith('sub')):
            continue
        family = 'add' if opcode == 4 else 'sub'
        decoded_counts['pc_' + family] += 1
        immediate = ror32(word & 0xff, ((word >> 8) & 15) * 2)
        target = (pc + 8 + (immediate if opcode == 4 else -immediate)) & 0xffffffff
        row = dict(instruction=ins, computed_address=f'0x{target:08x}',
                   immediate=f'0x{immediate:08x}', family=family)
        if len(pc_control) < 4:
            pc_control.append(row)
        if START <= target < END:
            pc_immediate_candidates.append(row)
    assert decoded_counts['movw'] > 0 and decoded_counts['movt'] > 0
    assert decoded_counts['pc_add'] + decoded_counts['pc_sub'] > 0
    assert [(x['instruction']['vma'], x['computed_address']) for x in pc_immediate_candidates] == [
        ('0x002f6b88', '0x002f6b94'), ('0x002f6bd8', '0x002f6be4')]
    assert not mov_candidates
    result = dict(scope='A32-aligned .text census for direct MOVW low16/MOVT high16 components and ADD/SUB PC,#immediate producing an address inside [2f6b60,2f6db4). All candidate instruction words were checked with Capstone.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  body_start=f'0x{START:08x}', body_end_exclusive=f'0x{END:08x}',
                  decoded_counts=decoded_counts, mov_positive_controls=mov_control,
                  pc_immediate_positive_controls=pc_control,
                  mov_candidates=mov_candidates,
                  pc_immediate_candidates=pc_immediate_candidates,
                  candidate_consumer_windows={
                      'first_switch': im.disasm(0x2f6b78, 0x2f6b94),
                      'second_switch': im.disasm(0x2f6bd0, 0x2f6be4),
                  },
                  limitations=['MOVW can load a nearby base followed by arithmetic; absence of exact low16 is not absence of all constructed pointers.',
                               'Some decoded MOVW/MOVT words can be embedded data; this is an encoding census, not code ownership proof.',
                               'Register-offset ADD/SUB, relative tables, indirect BX/BLX, runtime generated addresses, Thumb code and other components are not covered.',
                               'Opcode patterns in embedded data are possible; candidates require code ownership analysis.'])
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(decoded_counts=decoded_counts,
                          mov_candidates=len(mov_candidates),
                          pc_immediate_candidates=len(pc_immediate_candidates)), sort_keys=True))


if __name__ == '__main__':
    main()
