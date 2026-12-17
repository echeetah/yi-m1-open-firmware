#!/usr/bin/env python3
"""Read-only bounded provenance audit for indexed store caller 0x24c484."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x24bb44: ('push', '{r4, r5, r6, r7, sl, fp, lr}'),
    0x24bb48: ('mov', 'sl, r1'),
    0x24bb7c: ('mov', 'r1, sl'),
    0x24bb84: ('bl', '#0x24bbb0'),
    0x24bbb8: ('mov', 'r5, r1'),
    0x24c47c: ('mov', 'r1, r5'),
    0x24c484: ('bl', '#0x254050'),
    0x2b2258: ('mov', 'r1, #1'),
    0x2b22e0: ('mov', 'r1, r6'),
    0x2b22cc: ('mov', 'r6, #1'),
    0x2bf9fc: ('mov', 'r4, #1'),
    0x2bfa74: ('mov', 'r1, r4'),
    0x2bfc24: ('moveq', 'r1, #1'),
    0x2bfc2c: ('mov', 'r1, #1'),
    0x2bfcec: ('mov', 'r1, #1'),
    0x2bfd98: ('moveq', 'r1, #1'),
    0x2bfec0: ('mov', 'r1, #1'),
    0x2bfef8: ('mov', 'r1, #1'),
    0x2c18c4: ('mov', 'fp, #1'),
    0x2c1930: ('mov', 'r1, fp'),
    0x2c19ec: ('mov', 'fp, #1'),
    0x2c1a10: ('mov', 'r1, fp'),
    0x2c1ac0: ('mov', 'r1, #1'),
    0x2c1b38: ('mov', 'r1, #1'),
    0x2d0238: ('moveq', 'r1, #1'),
    0x2d0240: ('mov', 'r1, #1'),
    0x2d0354: ('mov', 'r1, #1'),
    0x2d0464: ('mov', 'r1, #1'),
    0x2d046c: ('mov', 'r1, #1'),
    0x24f248: ('push', '{r4, r5, r6, r7, sl, fp, lr}'),
    0x24f264: ('mov', 'sl, r1'),
    0x24f358: ('mov', 'r1, sl'),
    0x24f36c: ('bl', '#0x24ecd4'),
    0x24ecd4: ('push', '{r1, r2, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x24ecd8: ('sub', 'sp, sp, #0xd0'),
    0x24f19c: ('ldr', 'r1, [sp, #0xd0]'),
    0x24f1a4: ('bl', '#0x24bb44'),
    0x24d10c: ('mov', 'r1, #1'),
    0x290aac: ('ldr', 'r6, [r4, #0x54]'),
    0x290ab0: ('lsl', 'r6, r6, #0x1b'),
    0x290ab8: ('lsr', 'r6, r6, #0x1f'),
    0x290cec: ('mov', 'r1, r6'),
    0x2bfa0c: ('mov', 'r1, r4'),
    0x2c18cc: ('mov', 'r1, fp'),
    0x2c1a10: ('mov', 'r1, fp'),
    0x2c1ac0: ('mov', 'r1, #1'),
    0x2cd968: ('mov', 'r1, #1'),
    0x2cfce8: ('mov', 'r1, #1'),
    0x2d02dc: ('mov', 'r1, #1'),
    0x28c7f8: ('ldr', 'r1, [r4, #0x88]'),
    0x28c800: ('bl', '#0x24f248'),
    0x28a690: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x28a6a4: ('mov', 'r4, r0'),
    0x28a6a8: ('ldr', 'r8, [r4, #0x88]'),
    0x2df460: ('push', '{r4, r5, r6, r7, sl, lr}'),
    0x2df464: ('mov', 'r6, r0'),
    0x2df46c: ('ldr', 'r1, [pc, #0x254]'),
    0x2df470: ('rsb', 'r0, r6, r6, lsl #3'),
    0x2df474: ('add', 'r4, r1, r0, lsl #6'),
    0x2df478: ('str', 'r6, [r4, #0x88]'),
    0x2d67cc: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x2d6820: ('movne', 'r5, #1'),
    0x2d682c: ('moveq', 'r5, #0'),
    0x2d6a38: ('mov', 'r0, r5'),
    0x2d6e7c: ('mov', 'r0, r5'),
    0x2d70b0: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x2d7104: ('movne', 'r4, #1'),
    0x2d7110: ('moveq', 'r4, #0'),
    0x2d7390: ('mov', 'r0, r4'),
    0x2d7824: ('mov', 'r0, r4'),
    0x2d7a68: ('push', '{r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x2d7ab0: ('movne', 'r5, #1'),
    0x2d7abc: ('moveq', 'r5, #0'),
    0x2d81f0: ('mov', 'r0, r5'),
    0x2d82b4: ('mov', 'r0, r5'),
    0x2e0588: ('movs', 'r6, r0'),
    0x2e087c: ('mov', 'r6, r0'),
    0x2e1384: ('movs', 'sl, r0'),
}

BOUNDED_DIRECT = {
    0x2b225c, 0x2b22e4, 0x2bfa78, 0x2bfc28, 0x2bfc38,
    0x2bfcf0, 0x2bfd9c, 0x2bfec4, 0x2bff04, 0x2c1934,
    0x2c1b64, 0x2d023c, 0x2d024c, 0x2d0394, 0x2d0468,
    0x2d0478,
}

BOUNDED_UPSTREAM = {
    0x24d114, 0x290d04, 0x2bfa10, 0x2c18d0, 0x2c1a14,
    0x2c1ad0, 0x2cd96c, 0x2cfcec, 0x2d02e0,
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    rows = {}
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row, expected)
        rows[f'0x{address:08x}'] = row
    callers = im.branch_candidates([0x24bb44, 0x24bbb0, 0x24f248,
                                    0x28a690, 0x2df460])
    direct = {int(r['vma'], 16) for r in callers['0x0024bb44']}
    upstream = {int(r['vma'], 16) for r in callers['0x0024f248']}
    assert len(direct) == 17 and direct == BOUNDED_DIRECT | {0x24f1a4}
    assert len(upstream) == 10 and upstream == BOUNDED_UPSTREAM | {0x28c800}
    assert [r['vma'] for r in callers['0x0024bbb0']] == ['0x0024bb84']
    assert [r['vma'] for r in callers['0x0028a690']] == ['0x002e074c', '0x002e17f0']
    assert [r['vma'] for r in callers['0x002df460']] == [
        '0x002e070c', '0x002e0b40', '0x002e1780']
    assert rows['0x002df46c']['literal']['u32'] == '0xc145b2e8'
    # Check the visible assignments of the three callers' channel registers.
    channel_defs = {}
    for start, end, reg, expected_addrs in [
        (0x2d67cc, 0x2d6fb8, 'r5', {0x2d6820, 0x2d682c}),
        (0x2d70b0, 0x2d794c, 'r4', {0x2d7104, 0x2d7110}),
        (0x2d7a68, 0x2d8300, 'r5', {0x2d7ab0, 0x2d7abc}),
    ]:
        found = {int(r['vma'], 16) for r in im.disasm(start, end)
                 if r['operands'].startswith(reg + ',')
                 and r['mnemonic'].startswith(('mov', 'ldr', 'and', 'orr', 'eor', 'add',
                                                'sub', 'lsl', 'lsr', 'asr', 'rsb'))}
        assert found == expected_addrs, (hex(start), found)
        channel_defs[f'0x{start:08x}'] = [f'0x{x:08x}' for x in sorted(found)]
    # This is a bounded direct-address check, not a transitive memory-effect proof.
    direct_saved_slot_writes = [r for r in im.disasm(0x24ecd8, 0x24f1a4)
                                if r['mnemonic'].startswith(('str', 'stm'))
                                and '[sp, #0xd0]' in r['operands']]
    assert not direct_saved_slot_writes
    evidence = {
        'scope': 'offline static; direct A32 callsites and local register provenance',
        'image_manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'anchors': rows,
        'direct_callers': callers,
        'bounded_24bb44_calls': [f'0x{x:08x}' for x in sorted(BOUNDED_DIRECT)],
        'bounded_24f248_calls': [f'0x{x:08x}' for x in sorted(BOUNDED_UPSTREAM)],
        'remaining_dynamic_source': '0x28c7f8: r1=[r4+0x88] -> 0x28c800',
        'positive_field_writer': '0x2df478: [c145b2e8+448*index+0x88]=index',
        'bounded_field_writer_direct_inputs': channel_defs,
        'direct_saved_slot_writes': direct_saved_slot_writes,
        'limits': [
            'Normal ARM ABI preservation assumed for r4, fp, sl and r5 across calls.',
            'Callee-side, indirect, alias, IRQ, and stack-pointer-escape effects are not exhausted.',
            'No runtime value of [r4+0x88] has been established.',
            'The identified field writer is not a complete writer census for the object.',
            'The three direct writer inputs are 0/1 only on normal ARM ABI-preserving paths.',
            'The indexed store may not be reached on every call path.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'direct': len(direct),
                      'direct_bounded': len(BOUNDED_DIRECT),
                      'upstream': len(upstream), 'upstream_bounded': len(BOUNDED_UPSTREAM)}))


if __name__ == '__main__':
    main()
