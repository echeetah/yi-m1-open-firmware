#!/usr/bin/env python3
"""SHA-bound static audit of direct copy ranges and one conditional no-call cut."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


COPIES = {
    0x2dfa48: (0x2dfa40, 0xe8, 0x2dfa44),
    0x2dfa58: (0x2dfa50, 0xfc, 0x2dfa54),
    0x2dfbf4: (0x2dfbec, 0x168, 0x2dfbf0),
    0x2dfc04: (0x2dfbfc, 0x17c, 0x2dfc00),
    0x2dfc14: (0x2dfc0c, 0x190, 0x2dfc10),
}

EXPECTED = {
    0x2df478: ('str', 'r6, [r4, #0x88]'),
    0x18dbb0: ('push', '{r0, lr}'),
    0x18dbd0: ('strb', 'r3, [r0], #1'),
    0x18dc0c: ('stm', 'r0!, {r3, r5, ip, lr}'),
    0x18dc3c: ('stmge', 'r0!, {r3, ip, lr}'),
    0x18dc58: ('strlt', 'r3, [r0], #4'),
    0x18dc78: ('strb', 'r3, [r0], #1'),
    0x2e1784: ('ldr', 'r0, [r7, #0x28]'),
    0x2e1788: ('cmp', 'r0, #0'),
    0x2e17a4: ('blxne', 'r3'),
    0x2e17a8: ('ldr', 'r0, [r7, #0x28]'),
    0x2e17ac: ('cmp', 'r0, #1'),
    0x2e17b0: ('bne', '#0x2e17c8'),
    0x2e17c4: ('blne', '#0x299914'),
    0x2e17c8: ('ldr', 'r1, [r7, #4]'),
    0x2e17cc: ('and', 'r0, r1, #0x18'),
    0x2e17d0: ('cmp', 'r0, #8'),
    0x2e17d4: ('beq', '#0x2e17e0'),
    0x2e17d8: ('tst', 'r1, #0x10000000'),
    0x2e17dc: ('beq', '#0x2e17ec'),
    0x2e17e8: ('bl', '#0x2e3514'),
    0x2e17ec: ('mov', 'r0, r5'),
    0x2e17f0: ('bl', '#0x28a690'),
    0x299914: ('push', '{r1, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x299918: ('sub', 'sp, sp, #0xdc'),
    0x29a064: ('ldr', 'r1, [sp, #0xdc]'),
    0x29a06c: ('str', 'r0, [r1, #8]'),
    0x29a088: ('ldr', 'r1, [sp, #0xdc]'),
    0x29a08c: ('strh', 'r0, [r1, #0xc]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    anchors = {}
    for address, expected in EXPECTED.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
        anchors[f'0x{address:08x}'] = row
    found = [int(row['vma'], 16) for row in im.disasm(0x2df460, 0x2dfc28)
             if row['mnemonic'].startswith('bl') and row['operands'] == '#0x18dbb0']
    assert found == list(COPIES)
    ranges = []
    for call, (dest_pc, offset, length_pc) in COPIES.items():
        d = im.disasm(dest_pc, dest_pc + 4)[0]
        l = im.disasm(length_pc, length_pc + 4)[0]
        c = im.disasm(call, call + 4)[0]
        assert (d['mnemonic'], d['operands']) == ('add', f'r0, r4, #0x{offset:x}')
        assert (l['mnemonic'], l['operands']) == ('mov', 'r2, #0x14')
        assert (c['mnemonic'], c['operands']) == ('bl', '#0x18dbb0')
        anchors.update({x['vma']: x for x in (d, l, c)})
        ranges.append({'call': c['vma'], 'destination_offset': offset,
                       'length': 0x14, 'end_offset_exclusive': offset + 0x14,
                       'overlaps_channel_word': offset < 0x8c and offset + 0x14 > 0x88})
    assert not any(x['overlaps_channel_word'] for x in ranges)
    no_interposed_call_state = {'config_plus_0x28': 0, 'config_plus_0x4': 0}
    evidence = {
        'scope': 'offline static; five direct copy calls and local branch predicates only',
        'image_manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'anchors': anchors,
        'copy_ranges': ranges,
        'conditional_second_path_state': no_interposed_call_state,
        'conditional_second_path_effect':
            'skips BLX at 2e17a4, 299914 at 2e17c4, and 2e3514 at 2e17e8',
        'limits': [
            'The state of the config object has not been observed or proved reachable.',
            'Calls inside 2df460 and other aliases may still alter +0x88.',
            'The 299914 anchors are only two explicit stores, not a transitive effect proof.',
            'Memcpy range reasoning assumes standard semantics of 18dbb0 on length 0x14.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'copies': len(ranges),
                      'anchors': len(anchors)}))


if __name__ == '__main__':
    main()
