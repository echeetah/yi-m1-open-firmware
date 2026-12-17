#!/usr/bin/env python3
"""Read-only, bounded audit of the type-2 BLE context first-word writer."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x1e3158: ('ldr', 'r4, [pc, #0x1f8]'),
    0x1e31a8: ('strb', 'r0, [r4, #0xc]'),
    0x1e31dc: ('add', 'r0, r5, #0x6c'),
    0x1e31e0: ('mov', 'r1, #0'),
    0x1e31e4: ('bl', '#0x1fd350'),
    0x1fd35c: ('mov', 'r4, #0'),
    0x1fd360: ('ldr', 'r1, [pc, #-0x180]'),
    0x1fd368: ('add', 'fp, r1, r0, lsl #2'),
    0x1fd39c: ('ldr', 'r3, [fp, #0x1c]'),
    0x1fd3a0: ('mov', 'r2, r5'),
    0x1fd3a4: ('mov', 'r1, r4'),
    0x1fd3a8: ('and', 'r0, sl, #0xff'),
    0x1fd3ac: ('blx', 'r3'),
    0x1fcfcc: ('mov', 'r0, r6'),
    0x1fcfd0: ('bl', '#0x1debcc'),
    0x1debcc: ('ldr', 'r2, [pc, #0x1cc]'),
    0x1debd0: ('mov', 'r1, #4'),
    0x1debd8: ('ldr', 'r3, [pc, #0x1c8]'),
    0x1debdc: ('strh', 'r1, [r0], #0x18'),
    0x1debe0: ('stm', 'r0, {r2, r3, ip}'),
    0x1fd380: ('bl', '#0x1fd4cc'),
    0x1fd4d0: ('bl', '#0x1ed75c'),
    0x1ed770: ('ldr', 'r1, [r0, #0x44]'),
    0x1ed774: ('blx', 'r1'),
    0x1ed778: ('movs', 'r4, r0'),
    0x1ed77c: ('bne', '#0x1ed800'),
    0x1ed784: ('ldr', 'r2, [pc, #0x158]'),
    0x1ed790: ('ldrh', 'r2, [r1, #0x14]'),
    0x1ed7a0: ('mov', 'r0, r4'),
    0x1ed7ac: ('bl', '#0x1b0794'),
    0x1ed7cc: ('add', 'r0, r0, #1'),
    0x1ed7d0: ('cmp', 'r0, #3'),
    0x1ed7d4: ('blo', '#0x1ed784'),
    0x1ed7d8: ('movs', 'r1, r4'),
    0x1ed7dc: ('beq', '#0x1ed800'),
    0x1ed7e0: ('mov', 'r0, r5'),
    0x1ed7ec: ('ldr', 'r0, [r0, #0x60]'),
    0x1ed7f0: ('str', 'r5, [r4, #8]'),
    0x1ed7f4: ('str', 'r0, [r4, #0xc]'),
    0x1ed7f8: ('mov', 'r0, r4'),
    0x1ed800: ('mov', 'r0, #0'),
    0x1dec00: ('tst', 'sl, #0x80'),
    0x1dec08: ('ldr', 'r6, [pc, #0x1a0]'),
    0x1dec14: ('ldr', 'r7, [pc, #0x178]'),
    0x1dec2c: ('mov', 'r5, r2'),
    0x1dec34: ('ldreq', 'r2, [pc, #0x180]'),
    0x1dec40: ('ldreq', 'r3, [pc, #0x178]'),
    0x1dec4c: ('smlabbeq', 'r4, sl, r0, r2'),
    0x1dec5c: ('str', 'r5, [r4]'),
    0x1dec94: ('tst', 'sl, #0x80'),
    0x1deca4: ('str', 'r2, [r4]'),
    0x1dedc8: ('ldr', 'r0, [r5, #0xc]'),
    0x1dedcc: ('ldrb', 'r0, [r0, #0xc]'),
    0x1dedd0: ('cmp', 'r0, #2'),
    0x1deea4: ('ldr', 'r0, [r5]'),
    0x1deea8: ('ldr', 'r0, [r0, #8]'),
    0x1deeb4: ('ldr', 'r0, [r0, #0x10]'),
    0x1deebc: ('ldr', 'r0, [r0, #0x60]'),
    0x1deec4: ('str', 'r0, [r4, #4]'),
    0x1deed4: ('str', 'r4, [sp, #0x14]'),
    0x1deee0: ('bl', '#0x1df924'),
    0x1def10: ('cmp', 'r2, #2'),
    0x1def1c: ('cmpeq', 'r3, r0'),
    0x1df930: ('ldr', 'r0, [sl, #0x14]'),
    0x1df934: ('ldr', 'r0, [r0, #4]'),
    0x1df93c: ('bl', '#0x1deef4'),
    0x1df940: ('movs', 'r7, r0'),
    0x1dfbe4: ('ldr', 'r0, [sl, #0x14]'),
    0x1dfbec: ('ldrb', 'r0, [r0, #0xc]'),
    0x1dfbf4: ('ldrne', 'r0, [r7]'),
    0x1dfc10: ('bleq', '#0x2024a4'),
    0x1dfc34: ('str', 'r0, [r7]'),
    0x1dfd58: ('ldr', 'r1, [r5]'),
    0x1dfd60: ('ldr', 'r2, [r1, #0xc]'),
    0x1dfd6c: ('str', 'r2, [r5, #0x9c]'),
}


def store_census(im):
    """All aligned A32 *encodings*, including data false positives and conditional opcodes.

    This is an opcode census, not an undecidable proof about arbitrary runtime aliases.
    """
    result = {}
    needle = (0xc14562a4).to_bytes(4, 'little')
    for name, blob in im.blobs.items():
        counts = {'str_word': 0, 'stm': 0, 'pc_relative_str_target': 0,
                  'unresolved_register_address': 0}
        pc_matches = []
        encoded = hashlib.sha256()
        for off in range(0, len(blob) - 3, 4):
            w = int.from_bytes(blob[off:off + 4], 'little')
            pc = BASES[name] + off
            # ARM A32 single data transfer: 01, L=0, B=0.
            single_word = (w & 0x0c500000) == 0x04000000
            # ARM A32 block transfer: 100, L=0.
            block_store = (w & 0x0e100000) == 0x08000000
            if not single_word and not block_store:
                continue
            counts['str_word' if single_word else 'stm'] += 1
            encoded.update(pc.to_bytes(4, 'little'))
            encoded.update(w.to_bytes(4, 'little'))
            if single_word and ((w >> 16) & 15) == 15 and not (w & (1 << 25)):
                offset = w & 0xfff
                target = pc + 8 + (offset if w & (1 << 23) else -offset)
                if target == 0xc14562a4:
                    counts['pc_relative_str_target'] += 1
                    pc_matches.append(hex(pc))
            else:
                counts['unresolved_register_address'] += 1
        aligned_exact = [hex(BASES[name] + off) for off in range(0, len(blob)-3, 4)
                         if blob[off:off + 4] == needle]
        result[name] = dict(counts, encoded_store_pairs_sha256=encoded.hexdigest(),
                            aligned_exact_target_words=aligned_exact,
                            pc_relative_store_matches=pc_matches)
    return result


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    lit = {hex(pc): im.disasm(pc, pc+4)[0]['literal'] for pc in
           [0x1e3158,0x1fd360,0x1debcc,0x1debd8,0x1ed784,
            0x1dec08,0x1dec14,0x1dec34,0x1dec40]}
    assert [int(x['u32'],16) for x in lit.values()] == [
        0xc14504c8,0xc1457588,0x1df924,0x1debf4,0xc1456220,
        0x1020,0xc144f21c,0x55c4,0xaa4]
    target = 0xc144f21c + 0x55c4 + 0x1020 + 0xaa4
    assert target == 0xc14562a4
    assert 0xc1457588 + 0x24 == 0xc14575ac
    assert 0xc14575ac + 0x1c == 0xc14575c8
    assert all(0xc1456220 + i*0x2c != 0xc14504c8 for i in range(4))
    callers = im.branch_candidates([0x1fd350,0x1debf4,0x1ed75c])
    assert [x['vma'] for x in callers['0x001fd350']] == ['0x001e31e4']
    assert [x['vma'] for x in callers['0x001debf4']] == ['0x001fd124']
    assert [x['vma'] for x in callers['0x001ed75c']] == ['0x001fd4d0']
    census = store_census(im)
    assert all(not x['aligned_exact_target_words'] and
               not x['pc_relative_store_matches'] for x in census.values())
    result = {
        'scope': 'section 11: actual runtime writer to c14562a4, value provenance, bounded aligned A32 store census in all trusted sections',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows, 'literal_values': lit, 'direct_callers': callers,
        'store_census': census,
        'derived_type2_slot_zero_context': f'0x{target:08x}',
        'descriptor_registration': '0x1fcfd0 calls 0x1debcc with c14575ac (descriptor index 1); 0x1debe0 writes 0x1debf4 at c14575c8, which 0x1fd39c reads when r4=1',
        'context_writer': '0x1dec5c writes r5=r2 supplied to indirect callback at 0x1fd3ac; r0 constructor slot=0, r1 descriptor index=1',
        'r2_source': '0x1fd380 -> 0x1fd4cc -> 0x1ed75c; nonzero preliminary [driver+0x10]+0x44 result returns failure/null; successful result is c1456220+i*0x2c pool slot',
        'pool_candidates': [f'0x{0xc1456220+i*0x2c:08x}' for i in range(4)],
        'type2_event_copy': '0x1dfbf4 reads old [context], then 0x1dfc34 stores same word when p type byte !=1',
        'actual_event_pointer': '0x1dfd58/60 reads [[context]+0xc], stores it to event+0xc at 0x1dfd6c',
        'limits': [
            'Successful initialization writes q from c1456220+i*0x2c, not c14504c8; the concrete pool index depends on runtime occupancy. A failed preliminary callback or full pool yields null, and the constructor may continue through assertion handling.',
            'The requested equality [c14562a4]=c14504c8 is contradicted by the successful allocator path. It is not the pointer bridge used by the 0x1112 event.',
            'The actual pointer bridge is [[c14562a4]+0xc]=c14504c8 at event time; initialization alone does not prove absence of intervening writes.',
            'A32 opcode scanning also covers data bytes in .rodata/.data as false positives, while register-address stores remain potentially aliasing and cannot be discharged by a raw census.',
        ],
    }
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'evidence':str(out),'anchors':len(rows),
                      'store_census':{k:{n:v[n] for n in ('str_word','stm','pc_relative_str_target')}
                                      for k,v in census.items()}},ensure_ascii=False))


if __name__ == '__main__':
    main()
