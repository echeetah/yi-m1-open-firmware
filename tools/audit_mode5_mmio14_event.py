#!/usr/bin/env python3
"""Check an exact conditional MMIO-response witness for event 0xca04."""
import json
from pathlib import Path

from trusted_image import Image


def ins(im, addr, mnemonic, operands=None):
    row = im.disasm(addr, addr + 4)[0]
    assert row['mnemonic'] == mnemonic, (addr, row)
    if operands is not None:
        assert row['operands'] == operands, (addr, row)
    return row


def main():
    im = Image()
    # Outgoing 0x74 request and incoming response overwrite are different.
    ins(im, 0x2fd008, 'strb', 'r0, [sp, #2]')
    ins(im, 0x2fd010, 'strb', 'r0, [sp, #3]')
    ins(im, 0x2fdb30, 'strb', 'r1, [r5, #2]')
    ins(im, 0x2fdb38, 'strb', 'r0, [r5, #3]')
    ins(im, 0x2fd01c, 'ldrb', 'r0, [sp, #2]')
    ins(im, 0x2fd020, 'ldrb', 'r1, [sp, #3]')
    ins(im, 0x2fd080, 'bl', '#0x2f6070')
    ins(im, 0x2f608c, 'tst', 'r5, #8')
    ins(im, 0x2f6090, 'bne', '#0x2f60b0')
    ins(im, 0x2f6104, 'cmp', 'r5, #0x40')
    ins(im, 0x2600c, 'strb', 'r1, [sp, #0xd6]')
    ins(im, 0x26014, 'strb', 'r1, [sp, #0xd7]')
    ins(im, 0xaa648, 'ldrb', 'r0, [r0, #3]')
    ins(im, 0x1de30, 'orr', 'r0, r5, #0xca00')
    response = [0x14, 0x00, 0x00, 0x14]
    assert response[3] == response[0] ^ response[1] ^ response[2]
    pair = [response[0] >> 4, response[0] & 0xf]
    assert pair == [1, 4]
    packed = (pair[0] << 24) | (pair[1] << 16) | (response[1] << 8) | response[2]
    assert packed == 0x01040000
    assert 0xca00 | pair[1] == 0xca04
    ranges = {
        'irq_response_copy': (0x2fdb08, 0x2fdb50),
        'response_header_to_fifo': (0x2fd01c, 0x2fd084),
        'fifo_gate_and_store': (0x2f6070, 0x2f612c),
        'fifo_mailbox_bridge': (0x2f692c, 0x2f69c4),
        'mailbox_to_record': (0x25fd8, 0x26044),
        'record_to_event': (0xaa618, 0xaa654),
        'event_assembly': (0x1de04, 0x1de3c),
        'router_case': (0x1d25c, 0x1d270),
    }
    data = {
        'scope': 'conditional static witness only; controller response, IRQ timing, FIFO flag, delivery and router guards not observed on camera',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'hypothetical_response_bytes': response,
        'checksum_xor_first_three': response[0] ^ response[1] ^ response[2],
        'record_type_subcode': pair,
        'fifo_packed_word': f'0x{packed:08x}',
        'event_id': '0x0000ca04',
        'required_runtime_conditions': ['successful 0x74 response with status=0',
                                        'FIFO object flag +0x3bc bit 0x8 set',
                                        'FIFO count < 0x40',
                                        'mailbox delivery and GUI/router guards'],
        'disassembly': {name: im.disasm(start, end) for name, (start,end) in ranges.items()},
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-mmio14-event-174.json'
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'response': response,
                      'pair': pair, 'event_id': data['event_id']}))


if __name__ == '__main__':
    main()
