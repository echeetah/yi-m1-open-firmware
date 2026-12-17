#!/usr/bin/env python3
"""Read-only local proof of GUI event +8/+c and nested payload-word provenance."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


EXPECTED = {
    0x252a8: ('add', 'r1, sp, #0x10'),
    0x252ac: ('bl', '#0x30562c'),
    0x30562c: ('mov', 'r0, #0'),
    0x252b0: ('ldr', 'r2, [pc, #0x8f0]'),
    0x252b8: ('bl', '#0x2670c'),
    0x2670c: ('ldr', 'r0, [r2]'),
    0x26710: ('mov', 'r2, #0x98'),
    0x252bc: ('bl', '#0x126e08'),
    0x126e14: ('mov', 'r5, r1'),
    0x126e74: ('add', 'r1, r0, #8'),
    0x126e78: ('mov', 'r0, r5'),
    0x126e7c: ('bl', '#0x18dbb0'),
    0x252c0: ('cmp', 'r0, #0'),
    0x252c4: ('bne', '#0x25334'),
    0x252e0: ('ldr', 'r0, [sp, #0x10]'),
    0x25304: ('str', 'r0, [sp, #8]'),
    0x25308: ('add', 'r1, sp, #0x14'),
    0x2530c: ('str', 'r1, [sp, #0xc]'),
    0x25310: ('tst', 'r0, #0x10000'),
    0x25324: ('addeq', 'r0, sp, #8'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x14e3ac: ('push', '{r4, lr}'),
    0x14e3b4: ('bl', '#0x192c58'),
    0x192c58: ('mov', 'r4, r0'),
    0x192c5c: ('ldr', 'r0, [r4]'),
    0x14e3b8: ('ldr', 'r1, [r4, #4]'),
    0x14e3bc: ('str', 'r0, [sp, #0x34]'),
    0x14e3c0: ('str', 'r1, [sp, #0x38]'),
    0x14e3c4: ('cmp', 'r0, #0x400000'),
    0x14e3c8: ('bne', '#0x14e420'),
    0x14e420: ('add', 'r0, sp, #0x34'),
    0x14e424: ('bl', '#0x14df54'),
    0x14e484: ('add', 'r0, sp, #0x34'),
    0x14e488: ('bl', '#0x15de3c'),
    0x14e490: ('bl', '#0x14f47c'),
    0x14e498: ('bl', '#0x150064'),
    0x14e4a0: ('bl', '#0x150aa0'),
    0x14e4a8: ('bl', '#0x161ff4'),
    0x14e4ac: ('add', 'r0, sp, #0x34'),
    0x14e4b0: ('bl', '#0x14dd5c'),
    0x14dd68: ('bl', '#0x14dec8'),
    0x14dec8: ('mov', 'r5, r0'),
    0x14de2c: ('ldr', 'r0, [r5]'),
    0x14de30: ('str', 'r0, [sp, #0x28]'),
    0x14de34: ('ldr', 'r0, [pc, #0x64]'),
    0x14de38: ('str', 'r5, [sp, #0x2c]'),
    0x14de3c: ('ldr', 'r2, [r0, #0x78]'),
    0x14de40: ('add', 'r1, sp, #0x20'),
    0x14de44: ('blx', 'r2'),
    0x188af8: ('mov', 'ip, lr'),
    0x188afc: ('ldr', 'r0, [r1, #0xc]'),
    0x188b00: ('bl', '#0x188ae0'),
    0x188ae0: ('ldr', 'r0, [r0, #4]'),
    0x188ae4: ('ldr', 'r0, [r0]'),
    0x186134: ('bl', '#0x16993c'),
    0x16993c: ('ldr', 'r2, [r1, #8]'),
    0x169940: ('subs', 'r2, r2, #0x3a'),
    0x18614c: ('bl', '#0x188af8'),
    0x186150: ('cmp', 'r0, #0x6f'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in EXPECTED.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row, expected)
        anchors.append(row)
    assert im.disasm(0x252b0, 0x252b4)[0]['literal']['u32'] == '0xc14e1248'
    assert im.disasm(0x14de34, 0x14de38)[0]['literal']['u32'] == '0xc09bbf58'
    calls = im.branch_candidates([0x14e3ac, 0x14dd5c])
    assert [v['vma'] for v in calls['0x0014e3ac']] == ['0x00025328']
    assert [v['vma'] for v in calls['0x0014dd5c']] == ['0x0014e4b0']
    tables = {}
    for name, base, count, stride in (
            ('packet_type_to_gui_code', 0xc09b5750, 12, 8),
            ('gui_bridge_rows', 0xc09b08bc, 63, 16)):
        rows = [{'index': i, 'address': f'0x{base + i*stride + 4:08x}',
                 'code': f'0x{im.u32(base + i*stride + 4):08x}'} for i in range(count)]
        matches = [r for r in rows if int(r['code'], 16) == 0x3a]
        assert not matches
        tables[name] = {'rows_scanned': count, 'exact_code_0x3a': matches}
    result = {
        'scope': 'GUI queue first two words to GUI_event[+8] and nested 0x188af8 result; bounded saved-code table checks',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': anchors, 'direct_calls': calls, 'saved_tables': tables,
        'field_flow': [
            '0x126e08 receives GUI queue payload at caller sp+0x10: word0 code, word1 at sp+0x14.',
            '0x25304/0c constructs pair {code, &word1} at caller sp+8, passed to 0x14e3ac.',
            '0x14e3bc/c0 copies the pair into its own stack at +0x34/+0x38; five handlers can still modify this pair.',
            '0x14de2c/30 writes current pair.code to event[+8], and 0x14de38 writes &pair to event[+0xc] before synchronous callback.',
            '0x188af8 reads event[+0xc], then [pair+4], then [aux_payload], yielding GUI queue word1 if the pair and payload remain unchanged.'
        ],
        'limits': [
            'The relation to original queue word1 is conditional on no intervening changes by transformer, handlers, callbacks or aliases.',
            'Two saved code tables lack exact 0x3a; this does not exclude computed, transformed, indirect or runtime-written sources.',
            'No raw button, HTTP or BLE producer of the required event pair is established by this local field-flow proof.'
        ]
    }
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(anchors)} A32 anchors; two saved code tables; direct constructor callsites verified')


if __name__ == '__main__':
    main()
