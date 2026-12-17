#!/usr/bin/env python3
"""Read-only proof of the local modulo-three index update near 0x30a800."""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


TARGET = 0xc159c8fc
FILTERS = (0xc14c7e62, 0xc14c7e63)
ARRAY = 0xc14c7b07
ANCHORS = [
    (0x309d28, 'ldr', 'r0, [pc, #0x118]', 0x1583c),
    (0x309d30, 'bl', '#0x2fe740'),
    (0x309d34, 'cmp', 'r0, #0'),
    (0x309d38, 'blge', '#0x30a118'),
    (0x30a120, 'ldr', 'r5, [pc, #0xa04]', TARGET),
    (0x30a130, 'mov', 'r4, #0'),
    (0x30a13c, 'str', 'r4, [r5]'),
    (0x30a770, 'ldr', 'r4, [pc, #0x3b4]', TARGET),
    (0x30a7f4, 'ldr', 'r0, [r4]'),
    (0x30a7f8, 'bl', '#0x30ab68'),
    (0x30a7fc, 'movge', 'r0, #0'),
    (0x30a800, 'str', 'r0, [r4]'),
    (0x30ab68, 'add', 'r0, r0, #1'),
    (0x30ab6c, 'cmp', 'r0, #3'),
    (0x30ab70, 'mov', 'pc, lr'),
    (0x15d88, 'ldr', 'r0, [pc, #0x224]', TARGET),
    (0x15d8c, 'ldr', 'sb, [r0]'),
    (0x15d94, 'bl', '#0x30a8b4'),
    (0x15db0, 'ldr', 'r0, [pc, #0x1ec]', ARRAY),
    (0x15db4, 'mov', 'r1, #1'),
    (0x15db8, 'strb', 'r1, [r0, sb]'),
]
REFS = (0x155f0, 0x15d88, 0x30a120, 0x30a770, 0x30aafc)


def literal_refs(im):
    blob = im.blobs['text']
    result = []
    for ordinal, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        if (word & 0x0f7f0000) != 0x051f0000:
            continue
        at = BASES['text'] + ordinal*4
        location = at + 8 + (word & 0xfff)*(1 if word & (1 << 23) else -1)
        try: value = im.u32(location)
        except ValueError: continue
        if value == TARGET:
            result.append(dict(pc=f'0x{at:08x}', literal=f'0x{location:08x}',
                               instruction=im.disasm(at, at+4)[0]))
    return result


def main():
    output = Path(sys.argv[1])
    if output.exists(): raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for address, mnemonic, operands, *literal in ANCHORS:
        row = im.disasm(address, address+4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal: assert int(row['literal']['u32'], 16) == literal[0], row
        anchors.append(row)
    refs = literal_refs(im)
    assert tuple(int(r['pc'], 16) for r in refs) == REFS, refs
    exact = {}
    needle = struct.pack('<I', TARGET)
    for section, blob in im.blobs.items():
        addresses = []
        cursor = 0
        while True:
            index = blob.find(needle, cursor)
            if index < 0: break
            addresses.append(f'0x{BASES[section]+index:08x}')
            cursor = index+1
        exact[section] = addresses
    assert exact == {'text': ['0x00015fb4', '0x0030ab2c'], 'rodata': [], 'data': []}, exact
    table = [{'before': x, 'after_add': x+1, 'after_ge_3_reset': 0 if x+1 >= 3 else x+1}
             for x in (0, 1, 2)]
    assert [row['after_ge_3_reset'] for row in table] == [1, 2, 0]
    offsets = {f'0x{target:08x}': target-ARRAY for target in FILTERS}
    assert tuple(offsets.values()) == (0x35b, 0x35c)
    result = dict(scope='Conditional local invariant after 0x30a13c and under 0x30a7f4-800 only; not a global RAM writer census',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  auditor_sha256=sha(Path(__file__).read_bytes()),
                  anchors=anchors, exact_target_word_occurrences=exact,
                  aligned_A32_PC_literal_references=refs,
                  direct_initializer_caller=im.branch_candidates({0x30a118}),
                  index_update_callers=im.branch_candidates({0x30a760}),
                  local_inductive_transition=table,
                  indexed_write_target_offsets=offsets,
                  windows={'init_caller': im.disasm(0x309d28,0x309d3c),
                           'index_update': im.disasm(0x30a7dc,0x30a810),
                           'index_reader': im.disasm(0x15d80,0x15dc0)},
                  limitations=['Initializer call at 0x309d38 is conditional',
                               'No proof that these are the only runtime writers of c159c8fc',
                               'No guarantee the initializer precedes the active dialog or that RAM retains its value',
                               'No physical camera observation'])
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(anchors)} anchored instructions, {len(refs)} literal references, local index cycle 0→1→2→0')


if __name__ == '__main__': main()
