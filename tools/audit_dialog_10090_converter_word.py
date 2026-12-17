#!/usr/bin/env python3
"""Read-only, address-bound check of the 0x10090 converter's direct effects."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


def check(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = [
        (0x14e3bc, 'str', 'r0, [sp, #0x34]'),
        (0x14e420, 'add', 'r0, sp, #0x34'),
        (0x14e424, 'bl', '#0x14df54'),
        (0x14df5c, 'mov', 'r5, r0'),
        (0x14df6c, 'ldr', 'r0, [r5]'),
        (0x14df74, 'str', 'r5, [sp, #0x68]'),
        (0x14dfc8, 'subs', 'r1, r1, #0x1f'),
        (0x14dfcc, 'beq', '#0x14e188'),
        (0x14e188, 'mov', 'r0, #0'),
        (0x14e18c, 'bl', '#0x14ee5c'),
        (0x14e194, 'bl', '#0xa20b4'),
        (0x14e198, 'bl', '#0x14e540'),
        (0x14e19c, 'mov', 'r0, #0'),
        (0x14e1a0, 'bl', '#0x14e538'),
        (0x14e1a4, 'b', '#0x14e1d4'),
        (0x14e1d4, 'mvn', 'r0, #0'),
        (0x14e1d8, 'bl', '#0x14ec00'),
        (0x14e1dc, 'b', '#0x14e3a4'),
        (0x14ee5c, 'bx', 'lr'),
        (0xa20b8, 'strb', 'r0, [r1]'),
        (0x14e538, 'mov', 'r2, #0xc'),
        (0x14e53c, 'b', '#0x14e520'),
        (0x14e540, 'mov', 'r2, #1'),
        (0x14e544, 'b', '#0x14e520'),
        (0x14e524, 'strb', 'r0, [r1, r2]'),
        (0x14ec00, 'b', '#0x2642c'),
        (0x2642c, 'push', '{r1, lr}'),
        (0x26430, 'bl', '#0x7dacc'),
        (0x26434, 'ldr', 'r0, [pc, #0x24c]'),
        (0x26438, 'mov', 'r2, #4'),
        (0x2643c, 'bl', '#0x26cf8'),
        (0x26440, 'bl', '#0x14b414'),
        (0x7dacc, 'mov', 'r1, sp'),
        (0x7dad0, 'str', 'r0, [sp]'),
        (0x14e434, 'subs', 'r1, r1, r0'),
        (0x14e438, 'subs', 'r1, r1, #3'),
        (0x14e43c, 'bls', '#0x14e474'),
        (0x14e440, 'subs', 'r1, r1, #0xd'),
        (0x14e444, 'subs', 'r1, r1, #2'),
        (0x14e448, 'bls', '#0x14e474'),
        (0x14e44c, 'subs', 'r1, r1, #0xe'),
        (0x14e450, 'subs', 'r1, r1, #1'),
        (0x14e454, 'bls', '#0x14e474'),
        (0x14e458, 'subs', 'r1, r1, #3'),
        (0x14e45c, 'subs', 'r1, r1, #2'),
        (0x14e460, 'bls', '#0x14e474'),
        (0x14e464, 'subs', 'r1, r1, #5'),
        (0x14e46c, 'cmpne', 'r1, r0'),
        (0x14e470, 'bne', '#0x14e47c'),
        (0x14e488, 'bl', '#0x15de3c'),
        (0x14e490, 'bl', '#0x14f47c'),
        (0x14e498, 'bl', '#0x150064'),
        (0x14e4a0, 'bl', '#0x150aa0'),
        (0x15de40, 'ldr', 'r0, [r0]'),
        (0x15de48, 'subs', 'r0, r0, r1'),
        (0x14f490, 'subs', 'r5, r5, r0'),
        (0x14f4bc, 'subs', 'r5, r5, #1'),
        (0x14f4cc, 'subs', 'r5, r5, r0'),
        (0x14f4d0, 'poplo', '{r0, r4, r5, r6, pc}'),
        (0x15006c, 'ldr', 'r1, [r0]'),
        (0x15008c, 'bne', '#0x150818'),
        (0x150818, 'add', 'sp, sp, #0xc4'),
        (0x150ab4, 'ldr', 'r1, [r4]'),
        (0x150abc, 'subs', 'r1, r1, r0'),
        (0x150ac0, 'beq', '#0x150ad0'),
        (0x150ad8, 'mov', 'r0, #1'),
        (0x150adc, 'bl', '#0x14e7c4'),
    ]
    checked = [check(im, *row) for row in anchors]
    literal_expectations = {
        0x14e428: 0x10030,
        0x14e468: 0x10066,
        0x14e190: 0xc1514787,
        0x14e520: 0xc09c1c54,
        0x26434: 0x26214,
        0x14f484: 0x10020,
        0x14f4c8: 0xf00cf,
        0x150070: 0x10020,
        0x150084: 0x1f00e1,
        0x150ab8: 0x10090,
    }
    for pc, value in literal_expectations.items():
        assert im.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    code = 0x10090
    first_subtractions = [
        (0x14df80, 0x10), (0x14df88, 0x49), (0x14df94, 9),
        (0x14dfa0, 0xffbe), (0x14dfa8, 0x40), (0x14dfb0, 1),
        (0x14dfb8, 0xf), (0x14dfc0, 1), (0x14dfc8, 0x1f),
    ]
    residual = code
    first_arithmetic = []
    for pc, amount in first_subtractions:
        row = im.disasm(pc, pc + 4)[0]
        source = 'r0' if pc == 0x14df80 else 'r1'
        assert row['mnemonic'] == 'subs' and row['operands'].startswith(f'r1, {source}, ')
        residual = (residual - amount) & 0xffffffff
        first_arithmetic.append(dict(pc=row['vma'], subtract=f'0x{amount:x}',
                                     residual=f'0x{residual:08x}'))
    assert all(int(item['residual'], 16) != 0 for item in first_arithmetic[:-1])
    assert residual == 0
    assert code - 0x10020 - 1 == 0x6f
    assert code - 0x10090 == 0
    assert code - 0x10020 - 1 < 0xf00cf
    assert code - 0x10020 - 1 != 0x1f00e1
    post_residual = (code - 0x10030) & 0xffffffff
    for amount in (3, 0xd, 2, 0xe, 1, 3, 2, 5):
        post_residual = (post_residual - amount) & 0xffffffff
    assert post_residual == 0x35 and post_residual != 0x10066

    # The chosen special-case path never passes the event pointer (r5) to a
    # callee and has no direct write through it. This is not an alias proof.
    chosen = im.disasm(0x14e188, 0x14e1a8) + im.disasm(0x14e1d4, 0x14e1e0)
    assert not any(row['mnemonic'].startswith('str') and '[r5' in row['operands'] for row in chosen)
    assert not any(row['mnemonic'] == 'mov' and row['operands'].startswith('r0, r5') for row in chosen)
    result = dict(
        scope='Direct writes and explicit pointer flow of the 0x10090 special converter branch, assuming delivered event and unchanged parent stack word outside explicit flows.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        first_converter_subtractions=first_arithmetic,
        direct_special_case_stores=[
            {'pc': '0x000a20b8', 'destination': 'c1514787', 'value': 1},
            {'pc': '0x0014e524', 'destination': 'c09c1c54+1', 'value': 'return value of a20b4'},
            {'pc': '0x0014e524', 'destination': 'c09c1c54+0xc', 'value': 0},
        ],
        arithmetic=dict(event_code='0x00010090', middle_handler_after_minus_10020='0x70',
                        middle_handler_after_minus_1='0x6f',
                        ble_subtype_after_minus_10020_minus_1='0x6f',
                        a_dispatch_difference='0x0',
                        post_converter_filter_final_difference='0x35'),
        windows={
            'event_local_and_calls': im.disasm(0x14e3ac, 0x14e3c8)
                                     + im.disasm(0x14e420, 0x14e4a4),
            'first_converter_entry': im.disasm(0x14df54, 0x14df84),
            'first_converter_match': im.disasm(0x14dfb8, 0x14dfd8),
            'chosen_special_case': im.disasm(0x14e188, 0x14e1a8)
                                   + im.disasm(0x14e1d4, 0x14e1e0),
            'direct_stores': im.disasm(0x14ee5c, 0x14ee60)
                             + im.disasm(0xa20b4, 0xa20c0)
                             + im.disasm(0x14e51c, 0x14e548),
            'message_side_effect': im.disasm(0x14ec00, 0x14ec04)
                                   + im.disasm(0x2642c, 0x26448),
            'subsequent_handlers': im.disasm(0x15de3c, 0x15de9c)
                                   + im.disasm(0x14f47c, 0x14f4e4)
                                   + im.disasm(0x150064, 0x150094)
                                   + im.disasm(0x150aa0, 0x150ae0),
        },
        limitations=[
            'No direct special-case store through the event pointer was seen; calls, global aliases, DMA or concurrent tasks may still change the parent stack word.',
            'The 0x2642c path is a side effect with nested helpers and is not a proof of runtime delivery or temporal ordering.',
            'The manager gate and later BLE a0/inner guards remain dependent on live RAM state.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('0x10090 special converter: direct stores target other addresses; event-word alias remains open')


if __name__ == '__main__':
    main()
