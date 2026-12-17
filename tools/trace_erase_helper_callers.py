#!/usr/bin/env python3
"""Read-only A32 direct-caller census for erase helper 0x6c5c."""
import json
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha

if len(sys.argv) != 2:
    raise SystemExit('usage: trace_erase_helper_callers.py OUTPUT.json')
out = Path(sys.argv[1])
if out.exists():
    raise SystemExit('refuse overwrite')
im = Image()

targets = [0x6c5c, 0x77a8, 0xa5e4, 0xae70, 0xbeec, 0xc234, 0x9bd4]
raw = im.branch_candidates(targets)
refs = {k: [dict(**x, instruction=im.disasm(int(x['vma'], 16), int(x['vma'], 16)+4)[0])
             for x in v] for k, v in raw.items()}
expected_erase = [0x7eac, 0x7f88, 0x8a40, 0x9ab8, 0xa7e4, 0xc1e4, 0xc3d4]
assert [int(x['vma'], 16) for x in refs['0x00006c5c']] == expected_erase
assert [x['instruction']['mnemonic'] for x in refs['0x00006c5c']] == [
    'bl', 'bl', 'bl', 'bl', 'bl', 'blne', 'blne']
assert [int(x['vma'], 16) for x in refs['0x000077a8']] == [0x9b60]
assert [int(x['vma'], 16) for x in refs['0x0000a5e4']] == [0xae3c, 0xae68, 0xae9c]
assert [int(x['vma'], 16) for x in refs['0x0000ae70']] == [0x8370, 0x9a28, 0xbf84, 0xc2e8]
assert [int(x['vma'], 16) for x in refs['0x0000beec']] == [0x235a94, 0x235b14, 0x235b6c]
assert [int(x['vma'], 16) for x in refs['0x0000c234']] == [0x235a7c]
assert [int(x['vma'], 16) for x in refs['0x00009bd4']] == [0xae2c]

function_starts = [0x77a8, 0x8360, 0x8b00, 0xa5e4, 0xbeec, 0xc234]
for a in function_starts:
    assert im.disasm(a, a+4)[0]['mnemonic'] == 'push'
mode_bytes = im.read(0x43f992, 12)
mode_offsets = im.read(0x43f978, 24)
mode_table = []
for i, key in enumerate(mode_bytes):
    j = 11-i
    offset = int.from_bytes(mode_offsets[2*j:2*j+2], 'little')
    mode_table.append({'mode': f'0x{key:02x}', 'entry': f'0x{0x8b8c+offset:08x}'})
mode = {row['mode']: row['entry'] for row in mode_table}
assert mode['0x30'] == '0x00009608'
assert mode['0xf4'] == '0x00009a28'
assert mode['0xf9'] == '0x00009b5c'
assert mode['0xff'] == '0x00009330'
assert im.disasm(0x9608, 0x9610)[0]['operands'] == '#0x8360'
assert im.disasm(0x960c, 0x9610)[0]['operands'] == '#0x9308'
assert im.u32(0xafe0) == 0xc14dfe60
assert im.disasm(0xaa68, 0xaa6c)[0]['operands'] == 'r1, #1'
assert im.disasm(0xaa6c, 0xaa70)[0]['operands'] == 'r1, [r0]'
needle = (0xc14dfe60).to_bytes(4, 'little')
literal_occurrences = {}
for name, blob in im.blobs.items():
    addresses = []
    begin = 0
    while (i := blob.find(needle, begin)) >= 0:
        addresses.append(f'0x{BASES[name]+i:08x}')
        begin = i+1
    literal_occurrences[name] = addresses
assert literal_occurrences == {'text': ['0x0000afe0'], 'rodata': [], 'data': []}

windows = {
    'mode_30_exit': (0x9608, 0x9610),
    'mode_f4_entry': (0x9a28, 0x9a64),
    'mode_f9_ff_bridge': (0x9b4c, 0x9b68),
    'ae70_to_a5e4': (0xae70, 0xaeb4),
    'a5e4_state_write': (0xaa58, 0xaa7c),
    'a5e4_prefix': (0xa5e4, 0xa62c),
    'wrapper_nd1_choice': (0x235a60, 0x235aa0),
    'wrapper_section_zero_choice': (0x235a70, 0x235a84),
    'caller_77a8_a': (0x7e94, 0x7eb8),
    'caller_77a8_b': (0x7f74, 0x7f98),
    'caller_8b00': (0x9a9c, 0x9ad0),
    'caller_a5e4': (0xa7b0, 0xa7fc),
    'caller_beec': (0xc1cc, 0xc200),
    'caller_c234': (0xc3b4, 0xc3e8),
}
obj = {
    'scope': 'all ARM-aligned direct B/BL encodings to selected targets in trusted .text; no indirect-call completeness or firmware execution',
    'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
    'targets': refs,
    'verified_function_prologues': [im.disasm(a, a+4)[0] for a in function_starts],
    'mode_table': {'key_bytes': mode_bytes.hex(), 'reverse_offset_bytes': mode_offsets.hex(), 'rows': mode_table},
    'c14dfe60_literal_occurrences': literal_occurrences,
    'windows': {k: im.disasm(*v) for k, v in windows.items()},
}
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(obj, indent=2)+'\n')
print('erase-helper direct refs', len(refs['0x00006c5c']), 'mode keys', len(mode_table))
