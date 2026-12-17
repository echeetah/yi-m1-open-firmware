#!/usr/bin/env python3
"""Offline A32 evidence for mode-5 receive -> PTP container -> opcode switch."""
import json
import struct
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    windows = {
        'backend_event': (0x2fe258, 0x2fe29c),
        'mode5_receive': (0x3040dc, 0x3041bc),
        'read_dispatch': (0x3eaed0, 0x3eaf24),
        'read_backend_predicate': (0x3eafc8, 0x3eafd4),
        'backend5_read_adapter': (0x42c6d8, 0x42c728),
        'generic_usb_read': (0x2ec0e8, 0x2ec11c),
        'usb_receive_loop': (0x2ed7f4, 0x2ed8a8),
        'endpoint_status': (0x2edc9c, 0x2edd00),
        'endpoint_index': (0x2ed674, 0x2ed684),
        'endpoint_mapping_writer': (0x2ee5f8, 0x2ee654),
        'endpoint_mapping_ioctl': (0x42c904, 0x42c920),
        'ptp_header': (0x3033a8, 0x303418),
        'ptp_dispatch': (0x303628, 0x303684),
        'ptp_capture_branch': (0x303be0, 0x303c48),
        'ptp_default': (0x30405c, 0x3040b8),
    }
    groups = {name: im.disasm(*bounds) for name, bounds in windows.items()}
    rows = {int(row['vma'], 16): row for group in groups.values() for row in group}
    anchors = {
        0x2fe26c: ('subs', 'r1, r4, #4'),
        0x2fe274: ('cmp', 'r1, #1'),
        0x2fe290: ('mov', 'r0, #5'),
        0x2fe294: ('bl', '#0x3040dc'),
        0x3040ec: ('mov', 'r0, #2'),
        0x3040f0: ('bl', '#0x3096dc'),
        0x3040f4: ('cmp', 'r5, #5'),
        0x30412c: ('mov', 'r2, #4'),
        0x304130: ('mov', 'r0, #5'),
        0x304134: ('bl', '#0x3eaed0'),
        0x304140: ('cmp', 'r0, #4'),
        0x304178: ('sub', 'r2, r4, #4'),
        0x304188: ('mov', 'r0, #5'),
        0x30418c: ('bl', '#0x3eaed0'),
        0x30419c: ('cmp', 'r0, r4'),
        0x3041b4: ('bl', '#0x30333c'),
        0x3eaed8: ('bl', '#0x3eafc8'),
        0x3eaefc: ('bne', '#0x3eaf14'),
        0x3eaf1c: ('bl', '#0x42c6d8'),
        0x42c6e4: ('and', 'r1, r0, #0xff00'),
        0x42c6e8: ('bic', 'r0, r0, #0xff00'),
        0x42c714: ('mov', 'r0, ip'),
        0x42c718: ('bl', '#0x2ec0e8'),
        0x2ec114: ('bge', '#0x2ed7f4'),
        0x2ed894: ('mov', 'r1, sb'),
        0x2ed898: ('mov', 'r0, #1'),
        0x2ed89c: ('bl', '#0x2edc9c'),
        0x2edcac: ('bl', '#0x2ed674'),
        0x2edcbc: ('lsl', 'r2, r0, #1'),
        0x2ee5f8: ('ldrb', 'r2, [r0]'),
        0x2ee600: ('ldrbne', 'r3, [r0, #2]'),
        0x2ee610: ('ldr', 'ip, [pc, #-0x110]'),
        0x2ee618: ('str', 'r3, [r1, ip]!'),
        0x2ee620: ('str', 'r0, [r1, #4]'),
        0x42c908: ('bl', '#0x2ee5f8'),
        0x3033a8: ('ldrb', 'r0, [sl, #1]'),
        0x3033c4: ('str', 'r0, [sp, #0x140]'),
        0x3033c8: ('ldrb', 'r0, [sl, #5]'),
        0x3033d8: ('strh', 'r0, [r1]'),
        0x3033dc: ('ldrb', 'r0, [sl, #7]'),
        0x3033f0: ('ldrh', 'r0, [r1, sp]'),
        0x303408: ('ldrb', 'r2, [sl, #0xb]'),
        0x303628: ('ldr', 'r1, [pc, #0x518]'),
        0x30362c: ('subs', 'r0, r0, r1'),
        0x303630: ('cmp', 'r0, #0x1a'),
        0x303638: ('add', 'r1, pc, #4'),
        0x30363c: ('bl', '#0x3bfe18'),
        0x303640: ('add', 'pc, pc, r1, lsl #2'),
    }
    for addr, want in anchors.items():
        got = rows[addr]
        assert (got['mnemonic'], got['operands']) == want, (hex(addr), got, want)
    assert rows[0x2edcb0]['literal']['u32'] == '0x21000148'
    assert rows[0x2edcd8]['literal']['u32'] == '0x210001b0'
    assert rows[0x2ee610]['literal']['u32'] == '0xc159c37c'
    direct_mapping_writer_calls = im.branch_candidates([0x2ee5f8])['0x002ee5f8']
    assert [x['vma'] for x in direct_mapping_writer_calls] == ['0x0042c908']
    assert rows[0x303628]['literal']['u32'] == '0x00001001'
    assert rows[0x303be8]['operands'] == '#0x3023cc'
    assert rows[0x303c14]['literal']['u32'] == '0x00002001'
    assert rows[0x304068]['literal']['u32'] == '0x00002005'
    # 0x303638 computes r1=PC+4=0x303644; 0x3bfe18 loads an indexed halfword.
    offsets = struct.unpack('<27H', im.read(0x303644, 27 * 2))
    switch = [{'opcode': f'0x{0x1001+i:04x}', 'table_halfword': f'0x{off:04x}',
               'target': f'0x{0x303648+4*off:08x}'} for i, off in enumerate(offsets)]
    assert switch[8]['target'] == '0x00303994'   # 0x1009
    assert switch[11]['target'] == '0x00303be0'  # 0x100c
    default = [x['opcode'] for x in switch if x['target'] == '0x0030405c']
    assert len(default) == 9
    table = im.read(0x835658, 21 * 12)
    other = [{'opcode': f'0x{struct.unpack_from("<I", table, i*12)[0]:04x}',
              'handler': f'0x{struct.unpack_from("<I", table, i*12+4)[0]:08x}'}
             for i in range(21)]
    assert '0x1009' not in {x['opcode'] for x in other}
    assert next(x['handler'] for x in other if x['opcode'] == '0x100c') == '0x0019ae48'
    out = Path(__file__).resolve().parents[1] / 'evidence/mode5-ptp-bulk-parser-182.json'
    obj = {
        'scope': 'static mode5 receive and PTP dispatcher, controller index1; exact mapping to descriptor endpoint 0x01 and live functionality still to verify',
        'section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'windows': groups, 'asserted_instruction_count': len(anchors),
        'switch_table_span': im.span(0x303644, 54), 'switch': switch,
        'switch_default_opcodes': default,
        'other_21_row_table_span': im.span(0x835658, 21 * 12),
        'other_21_row_table': other,
        'direct_mapping_writer_calls': direct_mapping_writer_calls,
    }
    out.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'windows': len(groups),
                      'switch_entries': len(switch), 'default_entries': len(default),
                      'other_table_rows': len(other)}))


if __name__ == '__main__':
    main()
