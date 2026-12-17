#!/usr/bin/env python3
"""Read-only bounded census of literal-derived OSD register writers."""
import hashlib
import json
from pathlib import Path
import struct

from trusted_image import BASES, Image

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'evidence/osd-register-writers-v1.json'

LITERALS = {
    0x30190000: (0x2194dc, 0x21a4d4, 0x21b43c, 0x2446ec, 0x323cc4),
    0x30190014: (0x21b438, 0x21e584),
}

# Each writer has an exact opcode and a nearby literal-derived base. This is a
# positive list, not a claim that every computed/aliased MMIO address is found.
WRITERS = {
    0x30190000: {
        0x21b160: '000084e5',  # init path after r4 <- 0x30190000
        0x21b408: '000084e5',  # 16-byte record serializer
        0x21b910: '000081e5',  # shared setter helper
        0x24403c: '00008105',  # guarded RAM restore
        0x244284: '000081e5',  # save/clear bits 0x77
        0x323bd4: '001080e5',  # guarded zero write
    },
    0x30190014: {
        0x21ae54: '000083e5',  # clear mapped bits
        0x21aea4: '000083e5',  # set mapped bits
        0x21af04: '141080e5',  # serialized register field update
        0x21afe4: '140084e5',  # init path
        0x21d968: '00008ce5',  # mode-dependent write
        0x21db3c: '00008305',  # conditional write
    },
}

CONTROL = {
    0x21aeac: '88059fe5', 0x21afd4: '60449fe5',
    0x21b400: '34409fe5', 0x21b90c: 'd8141fe5',
    0x21d8f0: '8ccc9fe5', 0x21dae8: '943a9fe5',
    0x24401c: 'c0c69fe5', 0x244024: 'bc169fe5',
    0x244028: '010050e1', 0x244034: '04009c05',
    0x244038: 'ac169f05', 0x24426c: '78149fe5',
    0x244270: '6cc49fe5', 0x244278: '04008ce5',
    0x244280: '7700c0e3', 0x244288: '58049fe5',
    0x24428c: '00008ce5', 0x244294: '5c49fdeb',
    0x323bb8: 'a7b9ffeb', 0x323bc0: '3500001a',
    0x323bcc: 'f0009fe5', 0x323bd0: '0010a0e3',
    0x21b15c: '0209a0e3', 0x241c8c: 'e10800ea',
    0x241c94: '730900ea',
}


def pc_literal_target(pc, word):
    # A32 word LDR, pre-indexed immediate, no writeback, PC base; U may vary.
    assert word & 0x0f7f0000 == 0x051f0000
    d = word & 0xfff
    return pc + 8 + (d if word & 0x00800000 else -d)


def main():
    if OUT.exists():
        raise SystemExit('refusing to replace prior evidence')
    image = Image()
    word_values = {}
    for name, blob in image.blobs.items():
        for value, expected in LITERALS.items():
            found = tuple(BASES[name] + 4*i for i, (w,) in
                          enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])) if w == value)
            if name == 'text':
                assert found == expected, (name, hex(value), found)
                word_values[f'0x{value:08x}'] = [f'0x{x:08x}' for x in found]
            else:
                assert not found, (name, hex(value), found)
    wanted = {a for seq in LITERALS.values() for a in seq}
    refs = {a: [] for a in wanted}
    blob = image.blobs['text']
    for i, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        if word & 0x0f7f0000 != 0x051f0000:
            continue
        pc = BASES['text'] + 4*i
        literal_pc = pc_literal_target(pc, word)
        if literal_pc in refs:
            row = image.disasm(pc, pc+4)[0]
            assert row['mnemonic'].startswith('ldr')
            refs[literal_pc].append({'pc': f'0x{pc:08x}', 'opcode': row['bytes_hex'],
                                     'insn': row['mnemonic'] + ' ' + row['operands']})
    actual_refs = {pc for group in refs.values() for pc in
                   (int(x['pc'], 16) for x in group)}
    expected_refs = {
        0x219448, 0x21a148, 0x21ae44, 0x21ae94, 0x21aeac,
        0x21afd4, 0x21b270, 0x21b400, 0x21b90c, 0x21d8f0,
        0x21dae8, 0x244038, 0x24426c, 0x323bcc,
    }
    assert actual_refs == expected_refs, (actual_refs - expected_refs, expected_refs - actual_refs)
    assert sum(map(len, refs.values())) == 14
    anchors = {}
    for pc, opcode in sorted({**CONTROL, **{p: v for group in WRITERS.values()
                                            for p, v in group.items()}}.items()):
        row = image.disasm(pc, pc+4)[0]
        assert row['bytes_hex'] == opcode, hex(pc)
        anchors[f'0x{pc:08x}'] = {'bytes': opcode, 'insn': row['mnemonic']+' '+row['operands']}
    for pc in (0x24401c, 0x244024, 0x244038, 0x24426c, 0x244270, 0x244288, 0x323bcc):
        row = image.disasm(pc, pc+4)[0]
        assert image.u32(pc_literal_target(pc, image.u32(pc))) == int(row['literal']['u32'], 16)
    assert image.u32(pc_literal_target(0x24401c, image.u32(0x24401c))) == 0xc1595578
    assert image.u32(pc_literal_target(0x244024, image.u32(0x244024))) == 0x115c
    assert image.u32(pc_literal_target(0x244288, image.u32(0x244288))) == 0x115c
    callers = image.branch_candidates([0x21b90c, 0x21b370, 0x21afc0, 0x244018, 0x244268])
    assert [len(callers[f'0x{x:08x}']) for x in (0x21b90c, 0x21b370, 0x21afc0, 0x244018, 0x244268)] == [4, 2, 1, 1, 1]
    result = {
        'scope': 'exact aligned literal values and A32 PC-relative word loads in trusted sections; static only',
        'source_manifest_sha256': hashlib.sha256((image.directory/'MANIFEST.json').read_bytes()).hexdigest(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'literal_positions': word_values,
        'literal_references': {f'0x{k:08x}': v for k, v in sorted(refs.items())},
        'reference_count': 14,
        'positive_store_sites': {f'0x{k:08x}': [f'0x{x:08x}' for x in sorted(v)] for k, v in WRITERS.items()},
        'positive_store_count': sum(map(len, WRITERS.values())),
        'anchors': anchors,
        'direct_callers': {k: [x['vma'] for x in v] for k, v in callers.items()},
        'critical_limit': 'Computed addresses, indirect callers, DMA, later modules and actual runtime ordering remain outside this bounded census.',
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('verified 14 literal references and 12 positive direct store sites')


if __name__ == '__main__':
    main()
