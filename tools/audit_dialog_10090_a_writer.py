#!/usr/bin/env python3
"""Read-only proof of the conditional 0x10090 GUI path to A=1.

This verifies saved code and data, not an external packet source or runtime reachability.
"""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


ANCHORS = {
    0x25f10: ('ldr', 'r4, [pc, #0x750]'),
    0x25f38: ('ldrb', 'r1, [r5, #2]'),
    0x25f40: ('cmp', 'r1, r2'),
    0x25f4c: ('cmpeq', 'r1, r2'),
    0x25f5c: ('cmp', 'r2, r1'),
    0x25f6c: ('cmpeq', 'r2, r1'),
    0x25f78: ('cmpeq', 'r1, r2'),
    0x25f80: ('add', 'r4, r4, #0x10'),
    0x25fb4: ('ldr', 'r1, [r4, #0xc]'),
    0x25fc0: ('blxne', 'r1'),
    0x260c4: ('bl', '#0x25efc'),
    0x262e4: ('tst', 'r0, #9'),
    0x262ec: ('bl', '#0x25fd8'),
    0x25aa0: ('bl', '#0x1a2cc'),
    0x25aa4: ('cmp', 'r0, #1'),
    0x25aa8: ('bne', '#0x25ad8'),
    0x25ac8: ('bl', '#0x2676c'),
    0x2676c: ('ldr', 'r1, [pc, #-0xb64]'),
    0x25ad8: ('mov', 'r2, #0x98'),
    0x25ae4: ('bl', '#0x18dbb0'),
    0x25ae8: ('ldr', 'r0, [pc, #0x128]'),
    0x25aec: ('str', 'r0, [sp]'),
    0x25af0: ('bl', '#0x11053c'),
    0x25af4: ('cmp', 'r0, #1'),
    0x25af8: ('beq', '#0x25b18'),
    0x25b08: ('bl', '#0x266e0'),
    0x25b0c: ('bl', '#0x126d88'),
    0x266e4: ('ldr', 'r2, [pc, #-0xb44]'),
    0x266e8: ('bl', '#0x3509c0'),
    0x266ec: ('mov', 'r2, #0x98'),
    0x3509c0: ('mov', 'r1, sp'),
    0x3509c4: ('ldr', 'r0, [r2]'),
    0x252b0: ('ldr', 'r2, [pc, #0x8f0]'),
    0x252bc: ('bl', '#0x126e08'),
    0x25310: ('tst', 'r0, #0x10000'),
    0x25314: ('ldrne', 'r1, [pc, #0x8a0]'),
    0x2531c: ('ldrbne', 'r0, [r1, r0]'),
    0x25320: ('cmpne', 'r0, #0'),
    0x25328: ('bleq', '#0x14e3ac'),
    0x14e3b4: ('bl', '#0x192c58'),
    0x14e3bc: ('str', 'r0, [sp, #0x34]'),
    0x14e424: ('bl', '#0x14df54'),
    0x14e498: ('bl', '#0x150064'),
    0x14e4a0: ('bl', '#0x150aa0'),
    0x14dfcc: ('beq', '#0x14e188'),
    0x14e1a4: ('b', '#0x14e1d4'),
    0x14e1d8: ('bl', '#0x14ec00'),
    0x14e1dc: ('b', '#0x14e3a4'),
    0x150aa8: ('bl', '#0x1497ec'),
    0x150aac: ('bl', '#0x150bc0'),
    0x150ab0: ('popeq', '{r0, r1, r4, pc}'),
    0x150ab4: ('ldr', 'r1, [r4]'),
    0x150ab8: ('ldr', 'r0, [pc, #0x88]'),
    0x150abc: ('subs', 'r1, r1, r0'),
    0x150ac0: ('beq', '#0x150ad0'),
    0x150ad8: ('mov', 'r0, #1'),
    0x150adc: ('bl', '#0x14e7c4'),
    0x150bc0: ('ldr', 'r1, [r0, #0x184]'),
    0x150bc4: ('ldr', 'r1, [r1]'),
    0x150bdc: ('cmpne', 'r1, #0x100'),
    0x14e7f8: ('streq', 'r2, [r1]'),
    0x14e7fc: ('moveq', 'r0, #1'),
    0x14e800: ('beq', '#0x14e778'),
    0x14e77c: ('ldr', 'r1, [pc, #0x598]'),
    0x14e780: ('cmp', 'r0, #1'),
    0x14e788: ('str', 'r0, [r1]'),
    0x2f635c: ('ldreq', 'r4, [pc, #0x3a4]'),
    0x2f6360: ('beq', '#0x2f678c'),
    0x2f678c: ('ldr', 'r1, [pc, #-0xb0]'),
    0x2f6790: ('lsl', 'r0, r4, #0x10'),
    0x2f6794: ('orr', 'r4, r1, r0, lsr #16'),
    0x2f6798: ('str', 'r4, [sp]'),
    0x2f6804: ('ldrb', 'r3, [sp]'),
    0x2f6808: ('bl', '#0x2f6f40'),
    0x2f680c: ('ldrb', 'r0, [sp, #3]'),
    0x2f6810: ('bl', '#0x2f6070'),
    0x2f6f40: ('ldrb', 'r2, [sp, #1]'),
    0x2f6f44: ('ldrb', 'r1, [sp, #2]'),
    0x2f6118: ('strblo', 'r0, [ip, #0xe]'),
    0x2f6b70: ('ldr', 'ip, [pc, #0x39c]'),
    0x2f6b74: ('subs', 'r0, r0, #0x65'),
    0x2f6b7c: ('adds', 'r0, r0, #0x65'),
    0x2f6b80: ('cmp', 'r0, #0x3a'),
    0x2f6b8c: ('ldrb', 'r8, [r8, r0]'),
    0x2f6b90: ('add', 'pc, pc, r8, lsl #2'),
    0x2f6c8c: ('cmp', 'r1, #0'),
    0x2f6c90: ('addeq', 'r2, ip, #0x90'),
    0x2f6c98: ('addne', 'r2, ip, #0x50'),
    0x2f6c9c: ('b', '#0x2f6d68'),
    0x2f6d68: ('strne', 'r2, [sp]'),
    0x2f6d8c: ('cmp', 'r2, #0'),
    0x2f6d94: ('ldrbne', 'r0, [sp, #3]'),
    0x2f6da8: ('blne', '#0x2f6070'),
    0x2fa2a0: ('mov', 'r7, #0x1f'),
    0x2fa2e4: ('subs', 'r7, r7, #1'),
    0x2fa300: ('mov', 'r7, #0x1f'),
    0x2fa318: ('mov', 'r1, #1'),
    0x2fa330: ('bl', '#0x2f6b60'),
    0x2fa344: ('subs', 'r7, r7, #1'),
    0x2fa6a0: ('mov', 'r1, #0'),
    0x2fa6a4: ('bl', '#0x2f6b60'),
    0x1a2cc: ('push', '{r1, r4, lr}'),
    0x1a2d0: ('bl', '#0x164cb4'),
    0x1a2d4: ('bl', '#0xdff94'),
    0x1a2d8: ('cmp', 'r0, #1'),
    0x1a2dc: ('bne', '#0x1a2f8'),
    0x1a2f8: ('b', '#0x170c4'),
    0x164cb4: ('mov', 'r4, #0'),
    0x170c4: ('mov', 'r0, r4'),
    0xdff9c: ('mov', 'r0, #0x314'),
    0xdffa0: ('bl', '#0x2f6fd8'),
    0xdffa4: ('lsls', 'r0, r0, #0x1e'),
    0xdffa8: ('movmi', 'r0, r4'),
    0xdffac: ('movpl', 'r0, #1'),
    0x2f6fd8: ('mov', 'r2, #0'),
    0x2f6fe0: ('cmp', 'r1, #0xd'),
    0x2f6ff8: ('orr', 'r0, r0, #0x22000000'),
    0x2f6ffc: ('ldr', 'r1, [r0]'),
    0x2f7004: ('moveq', 'r0, r1'),
    0x2f7008: ('bxeq', 'lr'),
}

LITERALS = {
    0x25f10: 0xc09b08bc,
    0x25ae8: 0x10090,
    0x2676c: 0x10080,
    0x266e4: 0xc14e1248,
    0x252b0: 0xc14e1248,
    0x25314: 0xc14c7df2,
    0x150ab8: 0x10090,
    0x14e77c: 0xc1514a28,
    0x1497ec: 0xc09bbf58,
    0x150bcc: 0xa01,
    0x150bd4: 0x15ff,
    0x2f635c: 0x02018054,
    0x2f678c: 0x01010000,
    0x2f6b70: 0x02018004,
}

WINDOWS = {
    'dispatch_row': (0x25efc, 0x25fc4),
    'worker_entry': (0x25fd8, 0x26030),
    'worker_dispatch': (0x260b0, 0x260cc),
    'worker_loop': (0x262dc, 0x26300),
    'producer': (0x25a98, 0x25b1c),
    'queue_adapter': (0x266e0, 0x266f4),
    'queue_receive': (0x252b0, 0x25330),
    'gui_entry': (0x14e3ac, 0x14e4b4),
    'first_converter': (0x14df78, 0x14dfe0),
    'first_converter_10090': (0x14e188, 0x14e1e0),
    'manager_gate_and_writer': (0x150aa0, 0x150b1c),
    'manager_gate_helper': (0x150bc0, 0x150be4),
    'counter_and_A_writer': (0x14e7c4, 0x14e808),
    'A_store': (0x14e778, 0x14e790),
    'lookalike_source': (0x2f633c, 0x2f6374),
    'lookalike_rewrite_and_fifo_call': (0x2f6788, 0x2f6814),
    'fifo_argument_adapter': (0x2f6f30, 0x2f6f4c),
    'exact_key_switch': (0x2f6b60, 0x2f6b94),
    'exact_key_switch_case': (0x2f6c84, 0x2f6ca0),
    'exact_key_switch_to_fifo': (0x2f6d88, 0x2f6dac),
    'bounded_direct_caller': (0x2fa280, 0x2fa34c),
    'producer_mode_gate': (0x1a2cc, 0x1a2fc),
    'producer_mode_mmio_read': (0xdff94, 0xdffb4),
    'mmio_read_adapter': (0x2f6fd8, 0x2f700c),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    assert [im.u32(a) for a in range(0xc09b08bc, 0xc09b08dc, 4)] == [
        0x54800102, 0, 0, 0x25a98, 0x94800102, 0, 0, 0x25b1c]
    rows = []
    for addr, expected in ANCHORS.items():
        row = im.disasm(addr, addr+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, row
        rows.append(row)
    for addr, want in LITERALS.items():
        row = im.disasm(addr, addr+4)[0]
        assert int(row['literal']['u32'], 16) == want, row
    # 0x10090 follows the equality at 0x14dfc8/cc, not the code-changing
    # 0x14e29c path; this alone does not bound effects of called helpers.
    residual = 0x10090
    for value in (0x10, 0x49, 9, 0xffbe, 0x40, 1, 0xf, 1, 0x1f):
        residual -= value
    assert residual == 0
    assert 0x10090 & 0xff == 0x90
    assert 0xc14c7df2 + 0x90 == 0xc14c7e82
    lookalike = (((0x02018054 << 16) & 0xffffffff) >> 16) | 0x01010000
    assert lookalike == 0x01018054
    lookalike_fifo = list(lookalike.to_bytes(4, 'big'))
    dispatch_fifo = list((0x54800102).to_bytes(4, 'little'))
    assert lookalike_fifo == [0x01,0x01,0x80,0x54]
    assert dispatch_fifo == [0x02,0x01,0x80,0x54]
    # For r0=0x29 the 59-byte table selects 0x2f6c8c. That branch
    # constructs the exact key only when r1!=0; direct caller reachability
    # is a separate question.
    switch_byte = im.read(0x2f6b94 + 0x29, 1)[0]
    assert switch_byte == 0x3d
    switch_target = 0x2f6b98 + 4 * switch_byte
    assert switch_target == 0x2f6c8c
    assert 0x02018004 + 0x50 == 0x02018054
    assert 0x02018004 + 0x90 == 0x02018094
    callers = im.branch_candidates([0x2f6b60])['0x002f6b60']
    expected_callers = [0x2fa2d0,0x2fa330,0x2fa364,0x2fa38c,
                        0x2fa3dc,0x2fa404,0x2fa42c,0x2fa46c,
                        0x2fa4a0,0x2fa4d4,0x2fa6a4,0x2fa9c0,
                        0x2faa48,0x2fce4c,0x2fce80,0x2fced4,
                        0x2fcf68]
    assert [int(row['vma'],16) for row in callers] == expected_callers
    constant_call_args = {
        0x2fa364:(0x37,0), 0x2fa38c:(0x37,1),
        0x2fa3dc:(0x2a,0), 0x2fa404:(0x2a,1),
        0x2fa42c:(0x2c,0), 0x2fa46c:(0x2c,1),
        0x2fa4a0:(0x2b,0), 0x2fa4d4:(0x2b,1),
        0x2fa9c0:(0x6f,0), 0x2faa48:(0x70,0),
        0x2fce4c:(0x37,1), 0x2fce80:(0x2a,1),
        0x2fced4:(0x2c,1), 0x2fcf68:(0x2b,1),
    }
    for call,(r0,r1) in constant_call_args.items():
        before=im.disasm(call-8,call)
        assert before[0]['mnemonic']=='mov' and before[0]['operands']==f'r1, #{r1}',before
        assert before[1]['mnemonic']=='mov' and before[1]['operands']==f'r0, #{hex(r0)}',before
    # Both dynamic bit-loop callers hold r7 in [0,31]; their r0 value
    # mapping is r7 (<=26) or signed8(r7+0x1d) (27..31 -> 56..60).
    loop_r0_values = [n if n<=0x1a else n+0x1d for n in range(32)]
    assert 0x29 not in loop_r0_values
    assert (0x314 & 0xffff) | 0x22000000 == 0x22000314
    aligned = []
    for name,blob in im.blobs.items():
        for off in range(0,len(blob)-3,4):
            value = struct.unpack_from('<I',blob,off)[0]
            if value in (0x02018054, 0x54800102):
                aligned.append({'vma':f'0x{BASES[name]+off:08x}',
                                'section':name,'value':f'0x{value:08x}'})
    assert aligned == [
        {'vma':'0x002f6708','section':'text','value':'0x02018054'},
        {'vma':'0xc09b08bc','section':'data','value':'0x54800102'},
    ], aligned
    result = {
        'scope': 'Conditional saved-artifact path from dispatch row 0x54800102 to GUI event 0x10090 and A=1. External source, delivery, code preservation through helpers, manager state and device outcome unproven.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'dispatch_rows': [im.span(a, 16) for a in (0xc09b08bc, 0xc09b08cc)],
        'anchors': rows,
        'literals': {f'0x{a:08x}':f'0x{v:08x}' for a,v in LITERALS.items()},
        'converter_10090_subtraction_residual': residual,
        'queue_gate_byte': '0xc14c7e82',
        'manager_gate_early_return_values': ['0x00000000','0x00000a01','0x00002000','0x00002100'],
        'lookalike_literal_rewritten_word': f'0x{lookalike:08x}',
        'lookalike_fifo_bytes': lookalike_fifo,
        'required_dispatch_fifo_bytes': dispatch_fifo,
        'lookalike_aligned_census': aligned,
        'exact_key_switch': {
            'input_r0': '0x29', 'input_r1_required': 'nonzero',
            'table_byte':f'0x{switch_byte:02x}',
            'target':f'0x{switch_target:08x}',
            'r1_nonzero_word':'0x02018054',
            'r1_zero_word':'0x02018094',
            'bounded_dynamic_caller_r0_values': loop_r0_values,
            'constant_direct_caller_arguments': [
                {'call':f'0x{a:08x}','r0':f'0x{v[0]:x}','r1':v[1],
                 'setup':im.disasm(a-8,a)} for a,v in constant_call_args.items()],
            'direct_callers': callers,
            'scope_note': 'No observed direct caller supplies r0=0x29,r1!=0; indirect callers or computed state are not excluded.'
        },
        'producer_mode_gate': {
            'mmio_address':'0x22000314',
            'sufficient_condition_for_0x10090_branch':'bit 1 set on the first 0x2f6fd8(0x314) read makes 0xdff94 return -1 and 0x1a2cc return 0',
            'other_condition_note':'bit 1 clear enters additional helpers; final 0/1 depends on their state',
        },
        'windows': {name:im.disasm(a,b) for name,(a,b) in WINDOWS.items()},
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(f'{len(rows)} exact A32 anchors; 2 dispatch rows; {len(WINDOWS)} windows')


if __name__ == '__main__':
    main()
