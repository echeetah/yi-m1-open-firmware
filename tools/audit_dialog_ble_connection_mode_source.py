#!/usr/bin/env python3
"""Read-only bounded audit of a connection-like mode byte and ATT pointer gap."""

import json
from pathlib import Path
import struct
import sys

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x1e3158: ('ldr', 'r4, [pc, #0x1f8]'),
    0x1e3170: ('mov', 'r2, #0x24c'),
    0x1e3178: ('bl', '#0x1b0794'),
    0x1e31a0: ('mov', 'r0, #2'),
    0x1e31a8: ('strb', 'r0, [r4, #0xc]'),
    0x1e31b8: ('mov', 'r1, r4'),
    0x1e31c0: ('blx', 'r2'),
    0x1e3204: ('mov', 'r0, r4'),
    0x1e57f8: ('cmp', 'r1, #1'),
    0x1e5814: ('bl', '#0x1e3154'),
    0x1e5818: ('movs', 'r6, r0'),
    0x1e5828: ('strh', 'r0, [r6, #0x30]'),
    0x1e5830: ('strb', 'r0, [r6, #0x24]'),
    0x1e5840: ('add', 'r0, r6, #0x18'),
    0x1e5854: ('strh', 'r0, [r6, #0xe6]'),
    0x1e5860: ('strh', 'r0, [r6, #0xe8]'),
    0x1e586c: ('strh', 'r0, [r6, #0xea]'),
    0x1e5874: ('strb', 'r0, [r6, #0xec]'),
    0x1e5890: ('bl', '#0x1e5cf4'),
    0x1e8b0c: ('bl', '#0x1e3154'),
    0x1e8b1c: ('str', 'r4, [r7, #0x10]'),
    0x1e5cfc: ('mov', 'r4, r0'),
    0x1e5de0: ('add', 'r1, r4, #0x58'),
    0x1e5de8: ('bl', '#0x1f09a8'),
    0x1f09dc: ('str', 'r6, [r4]'),
    0x1f09f0: ('str', 'r4, [r6, #4]'),
    0x1dabac: ('strb', 'r1, [sl, #0x490]'),
    0x1dabb8: ('ldr', 'r2, [r5, #0xc]'),
    0x1dabc4: ('bl', '#0x1dcf60'),
    0x1dcf68: ('mov', 'r6, r2'),
    0x1dcfbc: ('ldrbne', 'r3, [r6, #0xc]'),
    0x1dcfc0: ('cmpne', 'r3, #2'),
    0x1dcfec: ('stm', 'sp, {r0, r1, r2, r6, sl}'),
    0x1dd690: ('ldr', 'r7, [sp, #0x3c]'),
    0x1dd694: ('ldr', 'sl, [sp, #0x44]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        rows.append(row)
    assert int(im.disasm(0x1e3158, 0x1e315c)[0]['literal']['u32'], 16) == 0xc14504c8
    target = 0xc14504c8
    literal_words = {}
    for name, blob in im.blobs.items():
        literal_words[name] = [f'0x{BASES[name]+i:08x}' for i in range(0, len(blob)-3, 4)
                               if struct.unpack_from('<I', blob, i)[0] == target]
    assert literal_words == {'text': ['0x001e3358'], 'rodata': [], 'data': []}
    callers = im.branch_candidates([0x1e3154, 0x1da4c0])
    assert [r['vma'] for r in callers['0x001e3154']] == ['0x001e5814', '0x001e8b0c']
    windows = {}
    for name, start, end in (
        ('connection_object_init', 0x1e3154, 0x1e320c),
        ('packet_branch_to_init', 0x1e57f8, 0x1e5898),
        ('second_init_caller', 0x1e8b0c, 0x1e8b4c),
        ('post_init_link', 0x1e5cf4, 0x1e5d4c),
        ('post_init_list_insert', 0x1e5dc4, 0x1e5e18),
        ('list_insert_helper', 0x1f09a8, 0x1f09f4),
        ('att_dispatch_pointer', 0x1dab88, 0x1dabcc),
        ('att_service_mode_check', 0x1dcf98, 0x1dcfe0),
        ('att_argument_bridge', 0x1dd684, 0x1dd6dc),
    ):
        windows[name] = im.disasm(start, end)
    result = {
        'scope': 'Mode byte 2 in one connection-like runtime object and unresolved alias to ATT event connection pointer',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'literal_words_for_c14504c8': literal_words,
        'direct_callers': callers,
        'windows': windows,
        'limits': [
            'The init writes 2 to c14504c8+0xc before copying connection packet fields on one shown branch.',
            'The ATT event retrieves its connection pointer from event+0xc, but equality to c14504c8 is not established.',
            'The connection packet is not labeled as bonded or unbonded by this evidence.',
            'Other connection objects, computed aliases, later writes, and runtime dispatch remain possible.',
        ],
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(rows),
                      'connection_mode_initializer': 2}, ensure_ascii=False))


if __name__ == '__main__':
    main()
