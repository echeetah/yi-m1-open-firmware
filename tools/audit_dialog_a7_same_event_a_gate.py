#!/usr/bin/env python3
"""Read-only audit: a7 event's own code versus the later A=1 handler."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


CODE = 0x200102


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
        (0x28414, 'ldr', 'r0, [pc, #-0x2c8]'),
        (0x2841c, 'bl', '#0x2547c'),
        (0x2548c, 'bl', '#0x3fefdc'),
        (0x254a0, 'str', 'r4, [sp]'),
        (0x192c58, 'mov', 'r4, r0'),
        (0x192c5c, 'ldr', 'r0, [r4]'),
        (0x14e3b4, 'bl', '#0x192c58'),
        (0x14e3bc, 'str', 'r0, [sp, #0x34]'),
        (0x14e424, 'bl', '#0x14df54'),
        (0x14e488, 'bl', '#0x15de3c'),
        (0x14e490, 'bl', '#0x14f47c'),
        (0x14e498, 'bl', '#0x150064'),
        (0x14e4a0, 'bl', '#0x150aa0'),
        (0x14df6c, 'ldr', 'r0, [r5]'),
        (0x14df7c, 'bl', '#0x14e510'),
        (0x14e510, 'mov', 'r1, #1'),
        (0x14e514, 'strb', 'r1, [r2]'),
        (0x14e04c, 'bne', '#0x14e3a4'),
        (0x15de40, 'ldr', 'r0, [r0]'),
        (0x14f488, 'ldr', 'r5, [r4]'),
        (0x14f490, 'subs', 'r5, r5, r0'),
        (0x14f4bc, 'subs', 'r5, r5, #1'),
        (0x14f4cc, 'subs', 'r5, r5, r0'),
        (0x14f4d8, 'cmp', 'r5, #2'),
        (0x14f4e0, 'pophi', '{r0, r4, r5, r6, pc}'),
        (0x15006c, 'ldr', 'r1, [r0]'),
        (0x150088, 'cmp', 'r1, r2'),
        (0x15008c, 'bne', '#0x150818'),
        (0x1500fc, 'ldr', 'r5, [r0, #4]'),
        (0x1507b0, 'mov', 'r0, #6'),
        (0x1507b4, 'bl', '#0x150838'),
        (0x1507c4, 'moveq', 'r0, #1'),
        (0x1507c8, 'streq', 'r0, [r1, #0x24]'),
        (0x150ab4, 'ldr', 'r1, [r4]'),
        (0x150ab8, 'ldr', 'r0, [pc, #0x88]'),
        (0x150abc, 'subs', 'r1, r1, r0'),
        (0x150ac0, 'beq', '#0x150ad0'),
        (0x150ac4, 'bl', '#0x370504'),
        (0x150ac8, 'bleq', '#0x14e7c4'),
        (0x150ad8, 'mov', 'r0, #1'),
        (0x150adc, 'bl', '#0x14e7c4'),
        (0x370504, 'cmp', 'r1, #1'),
        (0x370508, 'moveq', 'r0, #0'),
        (0x14e7ec, 'cmp', 'r0, #1'),
        (0x14e800, 'beq', '#0x14e778'),
        (0x14e788, 'str', 'r0, [r1]'),
    ]
    checked = [check(im, *row) for row in anchors]
    literal_expectations = {
        0x28414: CODE,
        0x150070: 0x10020,
        0x150084: 0x1f00e1,
        0x150ab8: 0x10090,
        0x14df78: 0xc14ca480,
        0x14df9c: 0xffbe,
        0x14dfe8: 0x1001f,
        0x14dff4: 0x60020,
        0x14e03c: 0x780d21,
        0x14f484: 0x10020,
        0x14f4c8: 0xf00cf,
    }
    for pc, value in literal_expectations.items():
        assert im.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert im.u32(0xc09c1c5c) == 1

    # The first stage's sequential SUBS tests for the 0x200102 event.
    # None of their equality branches match; the final comparison returns.
    subtractions = [
        (0x14df80, 0x10), (0x14df88, 0x49), (0x14df94, 9),
        (0x14dfa0, 0xffbe), (0x14dfa8, 0x40), (0x14dfb0, 1),
        (0x14dfb8, 0xf), (0x14dfc0, 1), (0x14dfc8, 0x1f),
        (0x14dfd0, 1), (0x14dfd8, 0xf), (0x14dfe0, 1),
        (0x14dfec, 0x1001f), (0x14dff8, 0x60020),
        (0x14e004, 2), (0x14e010, 2), (0x14e01c, 1),
        (0x14e024, 8), (0x14e030, 2), (0x14e040, 0x780d21),
    ]
    remaining = CODE
    arithmetic = []
    for pc, immediate in subtractions:
        row = im.disasm(pc, pc + 4)[0]
        expected_source = 'r0' if pc == 0x14df80 else 'r1'
        assert row['mnemonic'] == 'subs' and row['operands'].startswith(
            f'r1, {expected_source}, '), row
        borrow = remaining < immediate
        remaining = (remaining - immediate) & 0xffffffff
        arithmetic.append(dict(pc=row['vma'], subtract=f'0x{immediate:x}',
                               result=f'0x{remaining:08x}', borrow=borrow))
    assert all(int(row['result'], 16) != 0 for row in arithmetic)
    assert not any(row['borrow'] for row in arithmetic[:-1])
    assert arithmetic[-1]['borrow']
    assert remaining == 0xff9ff2f2
    assert (CODE - 0x10020 - 1) == 0x1f00e1
    assert (CODE - 0x10090) == 0x1f0072
    assert CODE not in (0x10090, 0x10091)
    middle_event_offset = CODE - 0x10020 - 1 - 0xf00cf
    assert middle_event_offset == 0x100012 and middle_event_offset > 2

    result = dict(
        scope='One a7-generated 0x200102 event, assuming unchanged first word through asynchronous/indirect side effects and successful delivery; direct same-event A writer is excluded, prior/later A state is not.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        source_event_code=f'0x{CODE:08x}',
        first_transform_subtractions=arithmetic,
        subtype_dispatch_value=f'0x{CODE - 0x10020 - 1:08x}',
        generic_a_dispatch_difference=f'0x{CODE - 0x10090:08x}',
        intermediate_handler_difference=f'0x{middle_event_offset:08x}',
        windows={
            'a7_event_send': im.disasm(0x28410, 0x28424)
                             + im.disasm(0x2547c, 0x254b0),
            'event_local_copy': im.disasm(0x14e3ac, 0x14e3c8),
            'first_transform': im.disasm(0x14df6c, 0x14e050),
            'middle_handlers': im.disasm(0x15de3c, 0x15de5c)
                               + im.disasm(0x14f47c, 0x14f4e8),
            'same_local_word_calls': im.disasm(0x14e484, 0x14e4a4),
            'ble_subtype_dispatch': im.disasm(0x150064, 0x150094)
                                    + im.disasm(0x1500fc, 0x15011c)
                                    + im.disasm(0x1507b0, 0x1507cc),
            'generic_a_dispatch': im.disasm(0x150aa0, 0x150ae4)
                                  + im.disasm(0x370504, 0x370510),
            'a_writer': im.disasm(0x14e7c4, 0x14e808),
        },
        limitations=[
            'The static code path and event word do not prove ATT subscription delivery or UUID match on a camera.',
            'The explicit arithmetic classifies the unchanged 0x200102 code; unmodelled indirect writes or a separate event can alter A.',
            'The a7 path may set internal guard G but does not itself establish A/B/C at the later a0 read; their prior and concurrent live values are unknown.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('a7 code 0x200102 misses 0x10090/0x10091 A handler in the same unchanged event')


if __name__ == '__main__':
    main()
