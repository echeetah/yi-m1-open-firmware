#!/usr/bin/env python3
"""Bounded read-only census of A32 immediate STR/STRB with offset 0x450.

This is a syntactic census, not a complete may-alias or reachable-code proof.
"""
import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


EXPECTED = [
    0x30444, 0x476a0, 0x6411c, 0xbba30, 0xff488, 0x111840,
    0x1eba70, 0x264b08, 0x27d0e0, 0x27d12c, 0x294874,
    0x29eff0, 0x2a1580, 0x2a15a4, 0x2a1d78, 0x2dd190,
    0x346b10, 0x3d1ce0, 0x3e86b0, 0x423088, 0x423e4c,
    0x425034, 0x4256e0,
]
GROUPS = {
    'not_positive_base_plus_450': [0x476a0, 0xff488, 0x111840, 0x1eba70, 0x3d1ce0],
    'sp_relative': [0x294874, 0x29eff0, 0x2a1580, 0x2a15a4, 0x2a1d78, 0x346b10],
    'fixed_c1409428': [0x30444, 0x6411c],
    'controller_like_base': [0x27d0e0, 0x27d12c, 0x423088, 0x4256e0],
    'stack_argument_at_all_direct_callers': [0x423e4c, 0x425034],
    'large_or_argument_structure_not_fully_excluded': [0xbba30, 0x264b08, 0x2dd190,
                                               0x3e86b0],
}
ANCHORS = {
    'pair_registry': [0x61bb74, 0xc09ccc58, 0xc09ccc58+0x414,
                      0xc09ccc58+0x450, 0xc09ccc58+0x45c],
    'positive_control': [0x186020, 0x1860c4],
    'fixed_other_base': [0x30430, 0x64114],
    'controller_like_base': [0x27cfdc, 0x27d004, 0x27d020, 0x27d04c,
                             0x422ff0, 0x422ff8, 0x42514c, 0x425154, 0x425158],
    'stack_callers': [0x4230a0, 0x3d7920, 0x3d792c, 0x419834, 0x419840],
    'third_stack_copy_callers': [0x3d5edc, 0x3d5ee0, 0x3d7a14, 0x3d7a18,
                                 0x3d8748, 0x3d874c, 0x3d8750, 0x39c658,
                                 0x419914, 0x419920],
    'large_structures': [0xbba2c, 0xbba30, 0xbba3c, 0x263a60,
                         0x264b08, 0x264b28, 0x2dd120, 0x2dd184,
                         0x2dd190, 0x3e865c, 0x3e86b0, 0x3e86c0,
                         0x42498c, 0x425034, 0x425050],
}


def main():
    target = Path(sys.argv[1])
    if target.exists():
        raise SystemExit('refusing to replace evidence')
    image = Image()
    pair = image.u32(0x61bb74)
    assert pair == 0xc09ccc58
    assert image.u32(pair) == 0x1d00
    assert image.u32(pair+0x414) == 0x186118
    assert image.u32(pair+0x450) == 2
    assert image.u32(pair+0x45c) == 0x1d01
    assert pair+0x450 == 0xc09cd0a8
    assert image.disasm(0x1860c4,0x1860c8)[0]['operands'] == 'r2, [r5]'

    blob = image.blobs['text']
    matches = []
    for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        # A32 single-data-transfer immediate (STR/STRB), L=0, imm12=0x450.
        # P/U/B/condition may vary; negative and post-index cases are retained.
        if word & 0x0e100fff == 0x04000450:
            pc = BASES['text'] + 4*index
            matches.append(pc)
    assert matches == EXPECTED, [hex(x) for x in matches]
    all_grouped = [x for v in GROUPS.values() for x in v]
    assert len(all_grouped) == len(set(all_grouped)) == len(EXPECTED)
    assert sorted(all_grouped) == EXPECTED

    # Other positive pre-index immediate stores that could overlap the four
    # bytes at +0x450: word offsets +0x44d..+0x453 and byte +0x451..+0x453.
    nearby = []
    for index, (word,) in enumerate(struct.iter_unpack('<I', blob[:len(blob)//4*4])):
        if word & 0x0e100000 != 0x04000000: continue
        if not (word & 0x01000000 and word & 0x00800000): continue
        offset = word & 0xfff
        if offset not in (0x44d,0x44e,0x44f,0x451,0x452,0x453): continue
        width = 1 if word & 0x00400000 else 4
        if offset + width <= 0x450 or offset >= 0x454: continue
        nearby.append(BASES['text']+4*index)
    assert nearby == [0x2d0b50,0x2d0b58]
    assert all('[sp,' in image.disasm(pc,pc+4)[0]['operands'] for pc in nearby)

    callers = image.branch_candidates([0x423098, 0x424988, 0x2dd118])
    assert [int(x['vma'],16) for x in callers['0x00423098']] == [0x3d792c,0x419840]
    assert [int(x['vma'],16) for x in callers['0x00424988']] == [0x3d7a18,0x3d8750,0x419920]
    assert len(callers['0x002dd118']) == 14
    assert image.disasm(0x3d5ee0,0x3d5ee4)[0]['operands'] == 'r2, sp, #4'
    assert image.disasm(0x39c658,0x39c660)[0]['operands'] == 'r1, sp, #4'
    assert image.disasm(0x42498c,0x424990)[0]['operands'] == 'r4, r2'

    result = {
        'scope': 'Aligned 32-bit A32 words in trusted decoded .text matching immediate STR/STRB with imm12=0x450. This does not cover STRH, nearby overlapping offsets, register-offset stores, adjusted base pointers, STM, memcpy, other ISA modes or reachability.',
        'manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'text_length': len(blob),
        'descriptor': {'registry_slot':image.span(0x61bb74,4),
                       'id':image.span(pair,4), 'callback':image.span(pair+0x414,4),
                       'gate_initial_word':image.span(pair+0x450,4),
                       'next_descriptor_id':image.span(pair+0x45c,4)},
        'groups': {name:[image.disasm(pc,pc+4)[0] for pc in pcs]
                   for name,pcs in GROUPS.items()},
        'nearby_positive_preindex_overlap_not_450': [image.disasm(pc,pc+4)[0]
                                                     for pc in nearby],
        'direct_branch_candidates':callers,
        'anchors':{name:[image.disasm(pc,pc+4)[0]
                         if BASES['text'] <= pc < BASES['text']+len(blob)
                         else image.span(pc,4)
                         for pc in pcs] for name,pcs in ANCHORS.items()},
        'windows':{
            'pair_setter':image.disasm(0x186000,0x1860cc),
            'other_fixed_base_1':image.disasm(0x30430,0x30448),
            'other_fixed_base_2':image.disasm(0x64110,0x64120),
            'controller_path':image.disasm(0x27d0c0,0x27d13c),
            'large_zeroing':image.disasm(0xbba20,0xbba50),
            'packed_struct':image.disasm(0x264ae0,0x264b30),
            'argument_writer':image.disasm(0x2dd118,0x2dd1a8),
            'float_structure':image.disasm(0x3e8634,0x3e86dc),
            'controller_copy_1':image.disasm(0x422fec,0x423098),
            'stack_arg_call_1':image.disasm(0x3d791c,0x3d7930),
            'stack_arg_call_2':image.disasm(0x419830,0x419844),
            'stack_arg_copy':image.disasm(0x423e3c,0x423e60),
            'argument_copy':image.disasm(0x424988,0x4249a0)+image.disasm(0x425024,0x425058),
            'third_stack_arg_call_1':image.disasm(0x3d5edc,0x3d5ee8)+image.disasm(0x3d7a14,0x3d7a1c),
            'third_stack_arg_call_2':image.disasm(0x3d8748,0x3d8754)+image.disasm(0x39c658,0x39c664),
            'third_stack_arg_call_3':image.disasm(0x419914,0x419924),
            'controller_copy_2':image.disasm(0x425148,0x425164)+image.disasm(0x4256c4,0x425704),
        },
    }
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(matches)} exact-offset candidates; {len(nearby)} nearby overlapping stores; '
          f'{len(callers["0x00423098"])} stack-proven direct callers of 0x423098')


if __name__ == '__main__':
    main()
