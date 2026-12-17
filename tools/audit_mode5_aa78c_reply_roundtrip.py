#!/usr/bin/env python3
"""Verify conditional reply handoff for the two mode-5 guard aa78c packets."""

import hashlib
import json
from pathlib import Path
import sys

from trusted_image import Image


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    windows = {
        'dispatcher_setup': im.disasm(0xc3124, 0xc3130),
        'callback_return': im.disasm(0x2f9464, 0x2f9484),
        'callback_tail': im.disasm(0xe2e8, 0xe2f0),
        'effect_return': im.disasm(0x11b98, 0x11ba0),
        'request_copy': im.disasm(0x2f5b0c, 0x2f5b7c),
        'wait_and_reply': im.disasm(0x2f5b7c, 0x2f5bdc),
        'receiver_copy': im.disasm(0x2f70e4, 0x2f7124),
        'dispatch_result': im.disasm(0x2f7030, 0x2f70e4),
        'receiver_reply': im.disasm(0x2f72b0, 0x2f7318),
        'reply_signal': im.disasm(0x2f973c, 0x2f9748),
        'source_pointer': im.disasm(0x2fd92c, 0x2fd938),
        'consumer_pointer': im.disasm(0x2fd8d0, 0x2fd8dc),
        'initial_pointer': im.disasm(0x2f5c34, 0x2f5c58),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xc3124: ('mov', 'r5, #0'),
        0xc3128: ('mov', 'r4, r0'),
        0x2f946c: ('bl', '#0x2f92c4'),
        0x2f9470: ('b', '#0xe2e8'),
        0x2f9478: ('mov', 'r4, r0'),
        0x2f947c: ('mov', 'r1, #2'),
        0xe2e8: ('mov', 'r0, r4'),
        0x11b98: ('mov', 'r0, r4'),
        0x11b9c: ('pop', '{r4, r5, r6, pc}'),
        0x2f5b20: ('bl', '#0x2fd92c'),
        0x2f5b24: ('ldrb', 'r0, [r4, #2]'),
        0x2f5b28: ('strb', 'r0, [r1, #2]'),
        0x2f5b4c: ('ldrb', 'r0, [r4, #7]'),
        0x2f5b50: ('strb', 'r0, [r1, #7]'),
        0x2f5b58: ('bl', '#0x395ea8'),
        0x2f5b5c: ('bl', '#0x19580c'),
        0x2f5b70: ('mov', 'r1, #0x20'),
        0x2f5b74: ('bl', '#0x1959d4'),
        0x2f5b7c: ('tst', 'r0, #0x20'),
        0x2f5b80: ('bne', '#0x2f5b90'),
        0x2f5b98: ('mvn', 'r1, #0x20'),
        0x2f5ba0: ('bl', '#0x2fd92c'),
        0x2f5ba4: ('ldrb', 'r0, [r1, #8]'),
        0x2f5ba8: ('strb', 'r0, [r4, #2]'),
        0x2f5bcc: ('ldrb', 'r0, [r1, #0xd]'),
        0x2f5bd0: ('strb', 'r0, [r4, #7]'),
        0x2f70ec: ('bl', '#0x2fd8d0'),
        0x2f7038: ('bl', '#0xc3124'),
        0x2f7044: ('mov', 'r6, r5'),
        0x2f7060: ('mov', 'r7, r5'),
        0x2f709c: ('ldrh', 'fp, [sl, #8]'),
        0x2f70a8: ('bl', '#0x2f976c'),
        0x2f70ac: ('blx', 'r1'),
        0x2f70b0: ('and', 'r6, r0, fp'),
        0x2f70b4: ('ldrh', 'fp, [sl, #0x10]'),
        0x2f70cc: ('orr', 'r0, r5, r6'),
        0x2f70d0: ('orr', 'r1, r0, r7'),
        0x2f70f0: ('ldrb', 'r1, [r0, #2]'),
        0x2f70f4: ('strb', 'r1, [sp, #0x12]'),
        0x2f7114: ('strb', 'ip, [sp, #0x16]'),
        0x2f711c: ('strb', 'r3, [sp, #0x17]'),
        0x2f72b0: ('bl', '#0x2f7030'),
        0x2f70d8: ('strb', 'r0, [r4, #4]'),
        0x2f70dc: ('strb', 'r1, [r4, #5]'),
        0x2f72b4: ('bl', '#0x2fd8d0'),
        0x2f72c0: ('strb', 'r1, [r0, #8]'),
        0x2f72c4: ('strb', 'r2, [r0, #9]'),
        0x2f72c8: ('ldrb', 'r3, [sp, #0x14]'),
        0x2f72cc: ('strb', 'r3, [r0, #0xa]'),
        0x2f72d0: ('ldrb', 'r3, [sp, #0x15]'),
        0x2f72d4: ('strb', 'r3, [r0, #0xb]'),
        0x2f72e0: ('ldrb', 'r3, [sp, #0x17]'),
        0x2f72e4: ('strb', 'r3, [r0, #0xd]'),
        0x2f72e8: ('cmp', 'r1, #0xf'),
        0x2f72ec: ('cmpeq', 'r2, #0'),
        0x2f72f0: ('bne', '#0x2f7304'),
        0x2f7304: ('ldr', 'r1, [pc, #0x944]'),
        0x2f7308: ('bl', '#0x2f973c'),
        0x2f730c: ('bl', '#0x19580c'),
        0x2f973c: ('ldr', 'r0, [r1]'),
        0x2f9740: ('mov', 'r1, #0x20'),
        0x2fd92c: ('ldr', 'r0, [pc, #-0xe0]'),
        0x2fd930: ('ldr', 'r1, [r0]'),
        0x2fd8d0: ('ldr', 'r1, [pc, #-0x84]'),
        0x2fd8d4: ('ldr', 'r0, [r1]'),
        0x2f5c40: ('ldr', 'r1, [pc, #0xa28]'),
        0x2f5c44: ('ldr', 'r0, [pc, #0xa40]'),
        0x2f5c4c: ('str', 'r0, [r1]'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    literals = {
        0x2fd92c: '0xc14616d4', 0x2fd8d0: '0xc14616d4',
        0x2f5c40: '0xc14616d4', 0x2f5c44: '0xdf368c00',
        0x2f7304: '0xc140e604',
    }
    for addr, want in literals.items():
        assert rows[addr]['literal']['u32'] == want, (hex(addr), rows[addr])
    assert 0x0d != 0x0f
    record = im.read(0x85cf98, 24)
    assert [int.from_bytes(record[i:i + 4], 'little') for i in range(0, 24, 4)] == [0, 0x2f6fc0, 0xffff, 0x2f9474, 0, 0]
    assert 0xc1401178 not in range(0xdf368c00, 0xdf368c00 + 0x3c4)
    prior = out.parent / 'mode5-aa78c-receiver-276-v4.json'
    result = {
        'scope': 'conditional 0d 08 request-reply handoff; same object slot and event handle',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected),
        'dispatch_record_0xd8_hex': record.hex(),
        'windows': windows,
        'derived': {
            'producer': '2f5b0c copies source[2..7] to object[2..7] and signals request bit0 through c140e604',
            'receiver': '2f70e4 snapshots object[2..7], 2f7030 rewrites local bytes[4..5] with callback result, then object[8..13] is populated',
            'returned_bytes': 'callback 2f9474 preserves original r0 through r4 and returns it; slot mask ffff passes the original halfword, other slots have zero masks, so 0d 08 packets produce the same six response bytes when not raced',
            'ack': 'for request 0d 08 the exceptional 0f 00 case is false, so 2f7308 signals bit20 through the same c140e604 handle',
            'waiter': 'if 2f5b0c wait returns bit20, it copies object[8..13] back into its original source[2..7]',
            'conditional_nonalias': 'with initialized unchanged object pointer df368c00, direct object writes are far from preference c1401178; source is aa78c local stack on the shown path',
            'limits': 'no proof of runtime delivery, ordering, no competing object writer, no IRQ/DMA effects, no cold-boot persistence or automatic backend 5',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
