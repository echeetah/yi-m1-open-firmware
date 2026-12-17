#!/usr/bin/env python3
"""Static, bounded A32 CFG candidate paths; never executes target instructions."""
import json
import re
import sys
from collections import deque
from pathlib import Path

from trusted_image import Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_ptbl_erase_cfg.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()
start, end, target = 0x8360, 0x8afc, 0x8a40
rows = im.disasm(start, end)
by_addr = {int(r['vma'], 16): r for r in rows}

def edges(address):
    # PTBL request count=2 was written at 0x9c24. If 0xae70 returns without
    # changing that RAM word, 0x8398 loads 2 and the two branches are fixed.
    if address == 0x83a0:
        return [0x83d4]
    if address == 0x83d8:
        return [0x8400]
    if address == 0x8444:
        return [0x8448]  # PTBL start=0; 0x8408 gives r6=0
    if address == 0x88f4:
        return [0x88f8]  # no write to r6 along the selected 0x8550/0x862c path
    r = by_addr[address]
    m, ops = r['mnemonic'], r['operands']
    if m.startswith('pop') and 'pc' in ops:
        return [address + 4] if m != 'pop' else []
    if m in ('bx', 'mov') and (m != 'mov' or ops.startswith('pc,')):
        return []
    if m.startswith('b') and '#0x' in ops:
        hit = re.search(r'#(0x[0-9a-f]+)', ops)
        dest = int(hit.group(1), 16)
        word = im.u32(address)
        if word & 0x0e000000 != 0x0a000000:
            return [address + 4]
        if word & 0x01000000:  # BL: summarize callee, keep local fallthrough
            return [address + 4]
        condition = word >> 28
        return [dest] if condition == 0xe else [dest, address + 4]
    return [address + 4]

def bfs(forbidden):
    q = deque([start])
    previous = {start: None}
    while q:
        a = q.popleft()
        if a == target:
            path = []
            while a is not None:
                path.append(a)
                a = previous[a]
            return list(reversed(path))
        for b in edges(a):
            if start <= b < end and b not in forbidden and b not in previous:
                previous[b] = a
                q.append(b)
    return None

# This is a structural CFG check only. External calls are opaque; this scan
# neither solves branch predicates nor claims that a path is runtime-feasible.
path = bfs({0x8814})
assert path and path[0] == start and path[-1] == target
assert not any(by_addr[a]['mnemonic'].startswith('strh') for a in path)
assert {a for a in path if im.u32(a) & 0x0f000000 == 0x0b000000} == {0x8370, 0x8a40}
assert im.u32(0x6ccc) == 0xe1c401b0  # strh r0,[r4,#0x10]
assert im.u32(0x6cfc) == 0xe1c401b8  # strh r0,[r4,#0x18]
assert im.disasm(0x6cc4, 0x6cc8)[0]['literal']['u32'] == '0x21801000'

# One assignment for the visible branch predicates, after 0x9c24 sets the
# request (count=2,start=0). These RAM values are assumptions, not observed
# camera state. Unmodelled initialization and other tasks may constrain them.
witness = dict(request_count=2, request_start=0, ae70_state=1,
               flags_m8a0=0x50, field_84=0, field_88=0,
               field_8c=3, field_92=0, field_a4=1, field_a8=1,
               field_aa=0, field_b0=1, field_b8=1,
               block_shift=1, reserved_block_a=100,
               mapped_block_a=0, mapped_block_b=0, block_limit=100)
w = witness
derived = dict(r6=w['request_start'] >> 2,
               r8=w['request_start'] & 3,
               block=((w['field_8c'] - 1) >> w['block_shift']) & 0xffff)
conditions = {
    'ae70_early_return': w['ae70_state'] == 1,
    '83a0_requested_count_nonzero': w['request_count'] != 0 and w['flags_m8a0'] & 0x50 == 0x50,
    '83d8_count_not_minus_one': w['request_count'] != 0xffffffff,
    '843c_geometry_pass': w['field_a4'] > (derived['r6'] >> w['block_shift']),
    '8444_start_not_minus_two': derived['r6'] != 0xfffffffe,
    '8454_b0_not_minus_one_or_start': w['field_b0'] not in (0xffffffff, derived['r6']),
    '8460_field88_not_minus_one': w['field_88'] != 0xffffffff,
    '855c_no_80f4': w['field_b0'] <= w['field_b8'],
    '8634_no_aa_branch': w['field_aa'] == 0,
    '88f4_start_not_minus_two': derived['r6'] != 0xfffffffe,
    '8908_a8_not_shifted_start': w['field_a8'] != derived['r6'] >> w['block_shift'],
    '8938_mask_zero': w['field_92'] & w['field_b8'] == 0,
    '8a20_mapping_present': w['field_8c'] != 0xffffffff,
    '6c5c_block_valid': derived['block'] != 0 and
        derived['block'] not in (w['reserved_block_a'], w['mapped_block_a'], w['mapped_block_b']) and
        derived['block'] < w['block_limit'],
}
assert all(conditions.values()), conditions
obj = {
    'scope': 'static A32 branch graph with PTBL count=2 conditional edges; no target execution or semantic feasibility claim',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'range': [f'0x{start:08x}', f'0x{end:08x}'],
    'target': f'0x{target:08x}',
    'forbidden_direct_program_pc': '0x00008814',
    'forced_edges_if_ae70_preserves_ptbl_count_2': {'0x000083a0': '0x000083d4',
                                                   '0x000083d8': '0x00008400',
                                                   '0x00008444': '0x00008448',
                                                   '0x000088f4': '0x000088f8'},
    'candidate_path': [by_addr[a] for a in path],
    'calls_on_path': [by_addr[a] for a in path
                      if im.u32(a) & 0x0f000000 == 0x0b000000],
    'local_ram_witness_assumptions': witness,
    'local_ram_witness_derived': derived,
    'local_branch_conditions': conditions,
    'helper_pre_erase': im.disasm(0x6c5c, 0x6cd0),
    'helper_erase_completion': im.disasm(0x6cf0, 0x6d00),
    'dispatch_prefix': im.disasm(0x8b00, 0x8b8c),
    'ptbl_request_setup': im.disasm(0x9c00, 0x9c30),
    'ae70_early_return': im.disasm(0xae70, 0xae84),
    'row_count': len(rows),
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, indent=2) + '\n')
print('candidate path', len(path), 'instructions; calls', len(obj['calls_on_path']))
