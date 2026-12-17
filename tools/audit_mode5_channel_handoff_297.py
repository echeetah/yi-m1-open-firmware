#!/usr/bin/env python3
"""Read-only direct A32 handoff from channel field writer to indexed caller."""

import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from trusted_image import BASES, Image, sha


ARRAY = 0xc145b2e8
EXPECTED = {
    0x2df464: ('mov', 'r6, r0'),
    0x2df46c: ('ldr', 'r1, [pc, #0x254]'),
    0x2df470: ('rsb', 'r0, r6, r6, lsl #3'),
    0x2df474: ('add', 'r4, r1, r0, lsl #6'),
    0x2df478: ('str', 'r6, [r4, #0x88]'),
    0x2dfc24: ('pop', '{r4, r5, r6, r7, sl, lr}'),
    0x2e0708: ('mov', 'r0, r6'),
    0x2e070c: ('bl', '#0x2df460'),
    0x2e0724: ('ldrne', 'r1, [pc, #0x2b8]'),
    0x2e0728: ('rsbne', 'r0, r6, r6, lsl #3'),
    0x2e072c: ('addne', 'r1, r1, r0, lsl #6'),
    0x2e0734: ('blne', '#0x299914'),
    0x2e0738: ('rsb', 'r0, r6, r6, lsl #3'),
    0x2e073c: ('lsl', 'r1, r0, #6'),
    0x2e0740: ('ldr', 'r4, [pc, #0x29c]'),
    0x2e0748: ('add', 'r0, r1, r4'),
    0x2e074c: ('bl', '#0x28a690'),
    0x2e1760: ('ldr', 'r1, [pc, #-0xd84]'),
    0x2e1764: ('rsb', 'r0, sl, sl, lsl #3'),
    0x2e1768: ('add', 'r5, r1, r0, lsl #6'),
    0x2e177c: ('mov', 'r0, sl'),
    0x2e1780: ('bl', '#0x2df460'),
    0x2e17a4: ('blxne', 'r3'),
    0x2e17c4: ('blne', '#0x299914'),
    0x2e17e8: ('bl', '#0x2e3514'),
    0x2e17ec: ('mov', 'r0, r5'),
    0x2e17f0: ('bl', '#0x28a690'),
    0x28a6a4: ('mov', 'r4, r0'),
    0x28a6a8: ('ldr', 'r8, [r4, #0x88]'),
    0x28c7f8: ('ldr', 'r1, [r4, #0x88]'),
    0x28c800: ('bl', '#0x24f248'),
    0x299914: ('push', '{r1, r4, r5, r6, r7, r8, sb, sl, fp, lr}'),
    0x299918: ('sub', 'sp, sp, #0xdc'),
    0x29a064: ('ldr', 'r1, [sp, #0xdc]'),
    0x29a06c: ('str', 'r0, [r1, #8]'),
    0x29a088: ('ldr', 'r1, [sp, #0xdc]'),
    0x29a08c: ('strh', 'r0, [r1, #0xc]'),
}

SLOTS = [0x284580, 0x28ea2c, 0x2df6c8, 0x2e09e4, 0x2e2788]
XREFS = {
    0x284580: [0x283e90, 0x283ee0],
    0x28ea2c: [0x28dbfc, 0x28dc3c],
    0x2df6c8: [0x2de96c, 0x2de97c, 0x2df46c, 0x2e05b4],
    0x2e09e4: [0x2e0724, 0x2e0740, 0x2e1760],
    0x2e2788: [0x2e1d08],
}


def direct_object_stores(im):
    stores = []
    for row in im.disasm(0x2df460, 0x2dfc28):
        mnemonic, operands = row['mnemonic'], row['operands']
        if not mnemonic.startswith(('str', 'stm')):
            continue
        if mnemonic.startswith('stm') and re.match(r'r4\b', operands):
            raise AssertionError(('unresolved STM from object base', row))
        if '[r4' not in operands:
            continue
        match = re.search(r'\[r4(?:, #([0-9a-fx]+))?\]', operands)
        assert match, ('unresolved r4 store', row)
        offset = int(match.group(1) or '0', 0)
        size = 1 if mnemonic.startswith('strb') else 2 if mnemonic.startswith('strh') else 4
        stores.append({'vma': row['vma'], 'offset': offset, 'size': size,
                       'overlaps_channel_word': offset < 0x8c and offset + size > 0x88})
    assert [x['vma'] for x in stores if x['overlaps_channel_word']] == ['0x002df478']
    return stores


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
    for address in (0x2df46c, 0x2e0724, 0x2e0740, 0x2e1760):
        assert anchors[f'0x{address:08x}']['literal']['u32'] == f'0x{ARRAY:08x}'
    blob = im.blobs['text']
    needle = struct.pack('<I', ARRAY)
    slots = [BASES['text'] + off for off in range(0, len(blob)-3, 4)
             if blob[off:off+4] == needle]
    assert slots == SLOTS
    assert all(needle not in im.blobs[s] for s in ('rodata', 'data'))
    xrefs = {slot: [] for slot in SLOTS}
    for off in range(0, len(blob)-3, 4):
        word = struct.unpack_from('<I', blob, off)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = BASES['text'] + off
        disp = word & 0xfff
        slot = pc + 8 + (disp if word & (1 << 23) else -disp)
        if slot in xrefs:
            xrefs[slot].append(pc)
    assert xrefs == XREFS
    stores = direct_object_stores(im)
    evidence = {
        'scope': 'offline static; direct A32 same-object paths and exact literal census',
        'image_manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'anchors': anchors,
        'array_literal_slots': [f'0x{x:08x}' for x in slots],
        'pc_relative_xrefs': {f'0x{k:08x}': [f'0x{x:08x}' for x in v]
                              for k, v in xrefs.items()},
        'writer_body_direct_object_stores': stores,
        'limits': [
            'Direct literal and store census excludes aliases, memcpy, indirect calls, and IRQ.',
            '2df460 has many callees after its first channel-field write; their effects are not exhausted.',
            '299914 can receive the same object pointer; only two explicit tail stores are anchored here.',
            'The 2e17f0 path contains an unknown BLX before the read.',
        ],
    }
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'anchors': len(EXPECTED),
                      'literal_slots': len(slots), 'xrefs': sum(map(len, xrefs.values())),
                      'direct_object_stores': len(stores)}))


if __name__ == '__main__':
    main()
