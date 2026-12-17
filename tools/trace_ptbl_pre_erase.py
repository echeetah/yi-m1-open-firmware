#!/usr/bin/env python3
"""Static local path predicates for the PTBL pre-body erase candidate.

Reads verified canonical bytes only; does not execute firmware or emulate MMIO.
"""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_ptbl_pre_erase.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()

path = (list(range(0xa5e4, 0xa610, 4)) +
        list(range(0xa628, 0xa678, 4)) +
        list(range(0xa6fc, 0xa728, 4)) +
        list(range(0xa7d0, 0xa7dc, 4)) +
        list(range(0xa7b0, 0xa7dc, 4)) +
        list(range(0xa7dc, 0xa7e8, 4)))

def branch_target(a):
    word = im.u32(a)
    if word & 0x0f000000 != 0x0a000000:  # conditional/unconditional B, not BL
        return None
    imm = word & 0xffffff
    if imm & 0x800000:
        imm -= 0x1000000
    return (a+8+imm*4) & 0xffffffff

for a,b in zip(path,path[1:]):
    assert b == a+4 or b == branch_target(a), (hex(a),hex(b))
assert path[0] == 0xa5e4 and path[-1] == 0xa7e4
assert {a for a in path if im.u32(a) & 0x0f000000 == 0x0b000000} == {0xa650,0xa7e4}
assert not any(im.disasm(a,a+4)[0]['mnemonic'].startswith('strh') for a in path)
assert im.disasm(0x682c,0x6830)[0]['operands'] == 'r7, [r0]'
assert im.disasm(0x6850,0x6854)[0]['operands'] == 'r0, [r4]'
assert im.disasm(0x6824,0x6828)[0]['literal']['u32'] == '0x21801010'
assert im.disasm(0x6828,0x682c)[0]['operands'] == 'r7, #0'
assert im.disasm(0x6844,0x6848)[0]['operands'] == 'r0, #0x30'
assert im.disasm(0x6848,0x684c)[0]['literal']['u32'] == '0x21801018'
assert im.disasm(0xa574,0xa578)[0]['operands'] == '#0xa588'
assert im.disasm(0xa704,0xa708)[0]['operands'] == 'r1, [r0]'

# One conditional assignment for the local branch predicates. Probe statuses
# and buffer contents are hypotheses about hardware, not observations.
w = dict(initial_ae70_state=2, a5e4_argument=1, flags_m8a0=0x50,
         field_b8=0xffffffff, staging_capacity=0x860,
         mapped_block_0=0, mapped_block_1=0, block_shift=1,
         probe_67fc_0_result=0,
         block_scan_6870_result=0, record_eddc_plus_2=0xffff,
         bitmap_for_block_1=0, field_a4=1, record_eddc_first=0,
         reserved_block=100, block_limit=100)
block = (w['mapped_block_1'] >> w['block_shift'])+1
conditions = {
    'ae70_does_not_return_early': w['initial_ae70_state'] != 1,
    'a5e4_avoids_recursive_8360': w['field_b8'] == 0xffffffff,
    'a5fc_bit40': bool(w['flags_m8a0'] & 0x40),
    'a640_capacity': w['staging_capacity'] >= 0x860,
    'a64c_bit40': bool(w['flags_m8a0'] & 0x40),
    'a564_selection': w['mapped_block_0'] & 0x80000000 == 0 and
        w['mapped_block_1'] & 0x80000000 == 0 and
        w['probe_67fc_0_result'] == 0 and
        w['block_scan_6870_result'] == 0 and block == 1,
    'a660_block_not_ffff': block != 0xffff,
    'a674_record_is_ffff': w['record_eddc_plus_2'] == 0xffff,
    'a724_bitmap_clear': w['bitmap_for_block_1'] & 2 == 0,
    'a7d8_first_iteration': 0 < w['field_a4'],
    'a7c0_first_record_differs': w['record_eddc_first'] != block,
    'a7d8_second_iteration_exits': 1 >= w['field_a4'],
    '6c5c_block_gate': block not in (0,w['reserved_block'],
                                    w['mapped_block_0'] >> w['block_shift'],
                                    w['mapped_block_1'] >> w['block_shift']) and
        block < w['block_limit'],
}
assert all(conditions.values()), conditions
assert im.disasm(0x67fc,0x6800)[0]['mnemonic'] == 'push'
assert im.disasm(0x6870,0x6874)[0]['mnemonic'] == 'push'

windows = {
    'ae70_entry': (0xae70,0xaeb4),
    'state_2_writer': (0xae10,0xae24),
    'state_1_or_0_writers': (0xa6c0,0xa708),
    'terminal_state_writer': (0xaa58,0xaa70),
    'a5e4_candidate_path': (0xa5e4,0xa7e8),
    'a564_block_picker': (0xa564,0xa5e4),
    '67fc_nand_probe': (0x67fc,0x6870),
    '65b4_controller_prefix': (0x65b4,0x66a0),
    '6870_block_scan': (0x6870,0x68c4),
    '6c5c_pre_erase': (0x6c5c,0x6cd0),
}
obj = {
    'scope': 'static local path and assumed branch predicates; hardware probe outputs and all call side effects are not resolved',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'candidate_path': [im.disasm(a,a+4)[0] for a in path],
    'candidate_path_instruction_count': len(path),
    'candidate_path_calls': [im.disasm(a,a+4)[0] for a in path
                             if im.u32(a) & 0x0f000000 == 0x0b000000],
    'assumed_state': w,
    'derived_block': block,
    'local_conditions': conditions,
    'windows': {k: im.disasm(*v) for k,v in windows.items()},
}
out.parent.mkdir(parents=True,exist_ok=True)
out.write_text(json.dumps(obj,indent=2)+'\n')
print('candidate path',len(path),'instructions, block',block)
