#!/usr/bin/env python3
"""Read-only bounds on one candidate source of the 0xca04 mailbox event."""
import json
import struct
from pathlib import Path

from trusted_image import Image, BASES


def main():
    im = Image()
    text = im.blobs['text']
    base = BASES['text']
    fifo_callers = im.branch_candidates((0x2f6070,))['0x002f6070']
    assert len(fifo_callers) == 15
    slots = [base + off for off in range(0, len(text)-3, 4)
             if struct.unpack_from('<I', text, off)[0] == 0xc140e780]
    slot_set = set(slots)
    xrefs = []
    for off in range(0, len(text)-3, 4):
        word = struct.unpack_from('<I', text, off)[0]
        if (word & 0x0e5f0000) != 0x041f0000:
            continue
        pc = base + off
        disp = word & 0xfff
        target = pc + 8 + (disp if word & (1 << 23) else -disp)
        if target in slot_set:
            xrefs.append(im.disasm(pc, pc+4)[0])
    assert len(slots) == 7 and len(xrefs) == 8
    assert len(im.branch_candidates((0x199894,))['0x00199894']) == 64
    assert im.disasm(0x2fd004,0x2fd008)[0]['operands'] == 'r0, #7'
    assert im.disasm(0x2fd00c,0x2fd010)[0]['operands'] == 'r0, #4'
    assert im.disasm(0x2fd01c,0x2fd020)[0]['operands'] == 'r0, [sp, #2]'
    assert im.disasm(0x2fd020,0x2fd024)[0]['operands'] == 'r1, [sp, #3]'
    assert im.disasm(0x2fd080,0x2fd084)[0]['operands'] == '#0x2f6070'
    windows = {
        'candidate_fifo_callsite': (0x2fcfd0, 0x2fd0a4),
        'candidate_helper': (0x2f6fc0, 0x2f6fd4),
        'nested_helper_2fda54': (0x2fda54, 0x2fdac4),
        'nested_helper_2fdd2c': (0x2fdd2c, 0x2fdd48),
        'nested_helper_395ea8': (0x395ea8, 0x395eb4),
        'nested_helper_192b1c': (0x192b1c, 0x192b28),
        'fifo_to_mailbox': (0x2f692c, 0x2f69c4),
        'receive_from_mailbox': (0x25fd8, 0x26044),
    }
    data = {
        'scope': 'direct A32 callers/literal references plus local path of 0x2fd080; not exhaustive for indirect mailbox/FIFO producers or asynchronous memory effects',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'fifo_direct_callers': fifo_callers,
        'mailbox_send_direct_callers': im.branch_candidates((0x199894,))['0x00199894'],
        'mailbox_handle_literal_slots': [f'0x{s:08x}' for s in slots],
        'mailbox_handle_pc_relative_xrefs': xrefs,
        'disassembly': {name: im.disasm(start,end) for name,(start,end) in windows.items()},
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-mailbox-source-173.json'
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'evidence': str(out), 'fifo_direct_callers': len(fifo_callers),
                      'mailbox_send_direct_callers': len(data['mailbox_send_direct_callers']),
                      'mailbox_handle_xrefs': len(xrefs)}))


if __name__ == '__main__':
    main()
