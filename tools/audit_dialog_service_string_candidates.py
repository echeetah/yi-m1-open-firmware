#!/usr/bin/env python3
"""Read-only triage of saved DIAG/FORMAT and INTERNAL MEMORY DUMP strings."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


STRINGS = {
    0x000475a8: 'INTERNAL MEMORY DUMP!!!',
    0x001090cc: 'DIAG',
    0x001090d4: 'FORMAT',
}

ANCHORS = {
    0x0004736c: ('addeq', 'r0, pc, #0x234'),
    0x00047374: ('b', '#0x47440'),
    0x00047440: ('bl', '#0x3ce568'),
    0x00047444: ('bl', '#0x328448'),
    0x0004744c: ('bl', '#0xc1424'),
    0x000c1464: ('ldrb', 'r1, [sl], #1'),
    0x00108d38: ('push', '{r4, r5, lr}'),
    0x00108d44: ('movne', 'r4, #0xf'),
    0x00108d4c: ('mov', 'r4, #0'),
    0x00108d54: ('cmp', 'r5, #0x22'),
    0x00108d58: ('movhi', 'r2, #0x22'),
    0x00108d60: ('bl', '#0x18dbb0'),
    0x00108d64: ('cmp', 'r5, #0x22'),
    0x00108d68: ('movgt', 'r5, #0x22'),
    0x00108d74: ('strb', 'r1, [r0, r5]'),
    0x00108d78: ('add', 'r1, pc, #0x34c'),
    0x00108d7c: ('bl', '#0x18ff34'),
    0x00108d84: ('beq', '#0x108da8'),
    0x00108d88: ('add', 'r1, pc, #0x344'),
    0x00108d90: ('bl', '#0x18ff34'),
    0x00108d98: ('ldrne', 'r1, [pc, #0x33c]'),
    0x00108da0: ('strbne', 'r0, [r1]'),
    0x00108da4: ('bne', '#0x108db8'),
    0x00108da8: ('ldr', 'r0, [pc, #0x330]'),
    0x00108db0: ('bl', '#0x190184'),
    0x00108db4: ('bl', '#0xf4b6c'),
    0x00108db8: ('mov', 'r0, r4'),
    0x00108dc0: ('pop', '{r4, r5, pc}'),
    0x0010bb48: ('bl', '#0x108d38'),
    0x00115ff0: ('bl', '#0x10bab4'),
    0x0018ff34: ('push', '{r4, r5, lr}'),
    0x0018ff50: ('ldrb', 'r1, [r0], #1'),
    0x00190184: ('mov', 'r2, r0'),
    0x000f4b70: ('ldr', 'r1, [pc, #0x120]'),
    0x000f4b7c: ('add', 'r2, r1, #0x4a0'),
    0x000f4b90: ('ldr', 'r3, [r0], #4'),
    0x003f175c: ('mov', 'r2, sl'),
    0x003f1760: ('mov', 'r1, r7'),
    0x003f1764: ('mov', 'r0, r6'),
}


def ror32(v, shift):
    return ((v >> shift) | (v << (32-shift))) & 0xffffffff if shift else v


def pc_immediate_references(im, targets):
    out = {f'0x{t:08x}': [] for t in targets}
    blob = im.blobs['text']
    for i, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob) & ~3])):
        if word & 0x0e000000 != 0x02000000 or (word >> 16) & 15 != 15:
            continue
        opcode = (word >> 21) & 15
        if opcode not in (2, 4):
            continue
        pc = BASES['text'] + i*4
        imm = ror32(word & 255, ((word >> 8) & 15)*2)
        target = (pc+8+(imm if opcode == 4 else -imm)) & 0xffffffff
        if target in targets:
            row = im.disasm(pc, pc+4)[0]
            if row['mnemonic'].startswith(('add', 'sub')):
                out[f'0x{target:08x}'].append(row)
    return out


def main():
    path = Path(sys.argv[1])
    if path.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        anchors.append(row)
    fixed_literals = {
        0x108d98: 0xc14c76d5,
        0x108da8: 0xc14039a8,
        0xf4b70: 0xc14038e4,
        0xf4b78: 0xc1403d88,
    }
    assert all(im.disasm(pc, pc+4)[0]['literal']['u32'] == f'0x{value:08x}'
               for pc, value in fixed_literals.items())
    strings = {f'0x{addr:08x}': dict(value=im.string(addr, 64), span=im.span(addr, len(value)+1))
               for addr, value in STRINGS.items()}
    assert all(strings[f'0x{addr:08x}']['value'] == value for addr, value in STRINGS.items())
    refs = pc_immediate_references(im, set(STRINGS))
    assert {k: [v['vma'] for v in rows] for k, rows in refs.items()} == {
        '0x000475a8': ['0x0004736c'],
        '0x001090cc': ['0x00108d78'],
        '0x001090d4': ['0x00108d88'],
    }
    assert [r['vma'] for r in im.branch_candidates([0x108d38])['0x00108d38']] == ['0x0010bb48']
    result = dict(scope='Three exact saved strings, aligned A32 PC-immediate references, direct branch to DIAG handler, and local consumers; no global transport or service census.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  strings=strings, pc_immediate_references=refs, anchors=anchors,
                  fixed_literals={f'0x{pc:08x}': f'0x{value:08x}' for pc, value in fixed_literals.items()},
                  windows={
                      'display_selection': im.disasm(0x47350,0x47378),
                      'display_sink': im.disasm(0x47434,0x47458),
                      'glyph_loop': im.disasm(0xc1424,0xc1484),
                      'diag_handler': im.disasm(0x108d38,0x108dc4),
                      'diag_dispatch': im.disasm(0x10bb38,0x10bb50),
                      'diag_other_dispatch': im.disasm(0x115fe0,0x115ffc),
                      'input_adapter': im.disasm(0x3f175c,0x3f176c),
                      'substring_helper': im.disasm(0x18ff34,0x18ff98),
                      'fixed_copy': im.disasm(0x190184,0x1901b4),
                      'fixed_compare': im.disasm(0xf4b6c,0xf4bac),
                  },
                  limitations=['The DIAG handler input transport and runtime entry conditions are not established.',
                               'Its local operations do not show arbitrary-address readback, but other dispatcher cases, indirect calls and unknown services remain open.',
                               'The memcpy size uses unsigned MOVHI cap 0x22; the terminator index uses signed MOVGT, so a very large r2 is not proven safe or bounded here.',
                               'The display string names an operation but its use as a glyph source does not establish whether a separate memory dump occurs elsewhere.'])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('DIAG/FORMAT and INTERNAL MEMORY DUMP string consumers verified')


if __name__ == '__main__':
    main()
