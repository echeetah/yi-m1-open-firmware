#!/usr/bin/env python3
"""Trace both b16ec aa78c packets to the 109e5c IPC gate."""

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
        'two_calls': im.disasm(0xb1718, 0xb172c),
        'packet_builder': im.disasm(0xaa78c, 0xaa7ec),
        'template_setup': im.disasm(0xa563c, 0xa5648),
        'packet3_fields': im.disasm(0xf3e08, 0xf3e1c),
        'packet1_fields': im.disasm(0xf3ee4, 0xf3ef0),
        'validator': im.disasm(0xaa6ec, 0xaa760),
        'validator_init': im.disasm(0x30d91c, 0x30d928),
        'status': im.disasm(0x195c58, 0x195d4c),
        'ipc_gate': im.disasm(0x109e5c, 0x109e94),
        'gate_test': im.disasm(0x3fa4fc, 0x3fa508),
        'transport_request': im.disasm(0x2f5b0c, 0x2f5b60),
        'transport_response': im.disasm(0x2f5b70, 0x2f5bd4),
        'transport_dest': im.disasm(0x2fd92c, 0x2fd938),
    }
    rows = {int(x['vma'], 16): x for group in windows.values() for x in group}
    expected = {
        0xb1718: ('mov', 'r0, #1'), 0xb171c: ('bl', '#0xaa78c'),
        0xb1720: ('mov', 'r0, #3'), 0xb1724: ('bl', '#0xaa78c'),
        0xaa794: ('subs', 'r1, r0, #1'), 0xaa798: ('beq', '#0xaa7c4'),
        0xaa7a0: ('cmp', 'r1, #2'), 0xaa7a8: ('bl', '#0xa563c'),
        0xaa7ac: ('mov', 'r0, sp'), 0xaa7b0: ('bl', '#0x18dbb0'),
        0xaa7b4: ('ldr', 'r0, [pc, #0x81c]'),
        0xaa7bc: ('bl', '#0xf3e08'),
        0xaa7c4: ('bl', '#0xa563c'),
        0xaa7c8: ('add', 'r0, sp, #0x1c'),
        0xaa7cc: ('bl', '#0x18dbb0'),
        0xaa7d0: ('ldr', 'r0, [pc, #0x800]'),
        0xaa7d4: ('str', 'r0, [sp, #0x1c]'),
        0xaa7dc: ('bl', '#0xf3ee4'),
        0xaa7e0: ('bl', '#0x109e5c'),
        0xa563c: ('mov', 'r2, #0x1c'),
        0xa5640: ('ldr', 'r1, [pc, #0x678]'),
        0xf3e08: ('str', 'r0, [sp]'),
        0xf3e10: ('strh', 'r0, [sp, #4]'),
        0xf3ee4: ('strh', 'r0, [sp, #0x20]'),
        0xaa6f0: ('bl', '#0x30d91c'),
        0xaa6f4: ('beq', '#0xaa71c'),
        0xaa6f8: ('ldrb', 'r0, [r5, #2]'),
        0xaa700: ('subs', 'r0, r0, #5'),
        0xaa704: ('cmpne', 'r0, #3'),
        0xaa708: ('bne', '#0xaa718'),
        0xaa718: ('cmp', 'r1, #0'),
        0xaa724: ('ldrb', 'r0, [r5, #2]'),
        0xaa728: ('subs', 'r0, r0, #2'),
        0xaa72c: ('bls', '#0xaa740'),
        0xaa730: ('cmp', 'r0, #0xd'),
        0xaa73c: ('bne', '#0xaa744'),
        0xaa748: ('bl', '#0x195c58'),
        0xaa750: ('tst', 'r0, #4'),
        0xaa754: ('mvnne', 'r4, #0'),
        0xaa758: ('mov', 'r0, r4'),
        0x30d91c: ('movs', 'r5, r0'),
        0x30d920: ('mov', 'r4, #0'),
        0x195c60: ('ldr', 'r0, [ip]'),
        0x195c68: ('cmp', 'r0, #0'),
        0x195c6c: ('bgt', '#0x195c7c'),
        0x195c70: ('ldr', 'r1, [r3]'),
        0x195c78: ('bne', '#0x195c84'),
        0x195c7c: ('mov', 'r0, #4'),
        0x195c90: ('movlt', 'r1, #8'),
        0x195c94: ('movge', 'r1, #0'),
        0x195c98: ('str', 'r1, [r2]'),
        0x195cd0: ('orr', 'r0, r0, #2'),
        0x195d18: ('orr', 'r0, r0, #1'),
        0x195d1c: ('str', 'r0, [r2]'),
        0x109e64: ('bl', '#0xaa6ec'),
        0x109e68: ('bl', '#0x3fa4fc'),
        0x109e6c: ('bne', '#0x109e90'),
        0x109e80: ('bl', '#0x2f5b0c'),
        0x3fa4fc: ('cmp', 'r0, #0'),
        0x2f5b20: ('bl', '#0x2fd92c'),
        0x2f5b28: ('strb', 'r0, [r1, #2]'),
        0x2f5b50: ('strb', 'r0, [r1, #7]'),
        0x2f5b7c: ('tst', 'r0, #0x20'),
        0x2f5ba8: ('strb', 'r0, [r4, #2]'),
        0x2f5bd0: ('strb', 'r0, [r4, #7]'),
        0x2fd92c: ('ldr', 'r0, [pc, #-0xe0]'),
        0x2fd930: ('ldr', 'r1, [r0]'),
    }
    for addr, want in expected.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    for addr, value in [(0xaa7b4, '0x080d0002'), (0xaa7d0, '0x080d0002'),
                        (0xa5640, '0x00530078'), (0x195c58, '0xc14de434'),
                        (0x195c64, '0xc15bc210'), (0x2fd92c, '0xc14616d4')]:
        assert rows[addr]['literal']['u32'] == value
    assert (0x080d0002).to_bytes(4, 'little')[2] == 0x0d
    prior = out.parent / 'mode5-b16ec-common-cutset-274-v1.json'
    result = {
        'scope': 'two aa78c(1/3) packets from b16ec; conditional normal task status path into 2f5b0c',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'prior_evidence_sha256': hashlib.sha256(prior.read_bytes()).hexdigest(),
        'asserted_instruction_count': len(expected), 'windows': windows,
        'derived': {
            'header': 'both packet builders overwrite first word with 0x080d0002, so source[2]=0x0d in both',
            'validator': 'type 0x0d bypasses aa678 and reaches 195c58; aa6ec tests only status bit 4 for rejection on this path',
            'normal_task_condition': 'if signed[c14de434]<=0 and [c15bc210]!=0 at 195c58, initial status is 0/8 and only bits 1/2 may be ORed, not bit 4',
            'ipc': 'under normal-task condition aa6ec returns 0, 109e6c does not skip 2f5b0c for either packet',
            'direct_buffer_writes': '2f5b0c writes request bytes through runtime *c14616d4 and may copy response bytes into aa78c local stack source',
            'limits': 'receiver/queue side effects, dynamic destination alias, scheduler/IRQ effects, runtime task state and preference preservation not established',
        },
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
