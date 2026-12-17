#!/usr/bin/env python3
"""Bounded A32/dataflow audit of RCDoShooting's deferred GUI sender candidate."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x162b1c, 'bl', '#0x14e6c8'),
    (0x162b24, 'bne', '#0x162b38'),
    (0x162b30, 'bl', '#0x1510a0'),
    (0x162b38, 'bl', '#0x163398'),
    (0x14e6cc, 'ldrsb', 'r0, [r1, #0xe]'),
    (0x16339c, 'ldr', 'r1, [pc, #0x18c]'),
    (0x1633a4, 'str', 'r4, [r1]'),
    (0x1633a8, 'strh', 'r4, [r1, #4]'),
    (0x1633ac, 'strb', 'r4, [r1, #6]'),
    (0x1633b0, 'mov', 'r0, #2'),
    (0x1633b4, 'str', 'r0, [r1, #8]'),
    (0x1633b8, 'bl', '#0x163130'),
    (0x1633bc, 'bl', '#0x163318'),
    (0x163130, 'ldr', 'r1, [pc, #0x18]'),
    (0x163134, 'b', '#0x40e20'),
    (0x40e20, 'str', 'r0, [r1, #4]'),
    (0x133100, 'ldr', 'sl, [pc, #-0x8cc]'),
    (0x133104, 'ldrsb', 'r0, [sl, #0x2b]'),
    (0x133108, 'cmp', 'r0, #0'),
    (0x13310c, 'bne', '#0x13331c'),
    (0x133114, 'bl', '#0x163130'),
    (0x163320, 'bl', '#0x163554'),
    (0x163324, 'popne', '{r0, r1, r2, r3, pc}'),
    (0x163328, 'ldr', 'r2, [pc, #0x204]'),
    (0x16332c, 'str', 'r2, [sp, #0xc]'),
    (0x163330, 'bl', '#0x1635b0'),
    (0x163344, 'bl', '#0x157284'),
    (0x16338c, 'mov', 'r0, sp'),
    (0x163390, 'bl', '#0x7d140'),
    (0x1635b4, 'str', 'r1, [r0]'),
    (0x7d144, 'mov', 'r5, r0'),
    (0x7d17c, 'mov', 'r1, r5'),
    (0x7d180, 'ldr', 'r0, [pc, #0x8d0]'),
    (0x7d184, 'mov', 'r2, #0x10'),
    (0x7d188, 'b', '#0x7d0bc'),
    (0x7d0bc, 'bl', '#0x26c94'),
    (0x26ca8, 'mov', 'r3, #0x15'),
    (0x26cac, 'str', 'r3, [sp]'),
    (0x26cb0, 'str', 'r0, [sp, #0x208]'),
    (0x26cb4, 'mov', 'r4, sp'),
    (0x26cb8, 'add', 'r0, r4, #4'),
    (0x26cbc, 'bl', '#0x18dbb0'),
    (0x26cd4, 'ldr', 'r2, [pc, #0xcc]'),
    (0x26cdc, 'ldr', 'r0, [r2]'),
    (0x26ce0, 'mov', 'r2, #0x20c'),
    (0x26ce4, 'bl', '#0x126d88'),
    (0x26a90, 'ldr', 'r2, [pc, #0x310]'),
    (0x26a9c, 'bl', '#0x126e08'),
    (0x26aa8, 'ldr', 'r0, [sp]'),
    (0x26aac, 'sub', 'r1, r0, #0x15'),
    (0x26ab0, 'cmp', 'r1, #1'),
    (0x26ab8, 'ldr', 'r1, [sp, #0x208]'),
    (0x26ac0, 'addne', 'r0, sp, #4'),
    (0x26ac4, 'blxne', 'r1'),
    (0x7d648, 'bl', '#0x96ae0'),
    (0x96ae0, 'mov', 'r4, r0'),
    (0x7d670, 'ldr', 'r0, [r4, #0xc]'),
    (0x7d674, 'bl', '#0x7daac'),
    (0x7dab0, 'mov', 'r2, #4'),
    (0x7dab4, 'bl', '#0x254e8'),
    (0x266b4, 'cmp', 'r0, #0'),
    (0x266c0, 'mov', 'pc, lr'),
    (0x254fc, 'ldr', 'r3, [pc, #0x6b4]'),
    (0x25504, 'str', 'r3, [sp]'),
    (0x25508, 'str', 'r0, [sp, #0x94]'),
    (0x25510, 'add', 'r0, r5, #4'),
    (0x25514, 'bl', '#0x18dbb0'),
    (0x25530, 'ldr', 'r2, [pc, #0x670]'),
    (0x25534, 'mov', 'r1, r5'),
    (0x25538, 'bl', '#0x2670c'),
    (0x2553c, 'bl', '#0x126d88'),
    (0x2670c, 'ldr', 'r0, [r2]'),
    (0x26710, 'mov', 'r2, #0x98'),
    (0x126eb4, 'mov', 'r2, r5'),
    (0x126eb8, 'mov', 'r1, r6'),
    (0x126dc4, 'bl', '#0x18dbb0'),
    (0x252a8, 'add', 'r1, sp, #0x10'),
    (0x252b0, 'ldr', 'r2, [pc, #0x8f0]'),
    (0x252bc, 'bl', '#0x126e08'),
    (0x252e0, 'ldr', 'r0, [sp, #0x10]'),
    (0x252e8, 'cmp', 'r0, r1'),
    (0x252ec, 'bne', '#0x25304'),
    (0x252f0, 'ldr', 'r1, [sp, #0xa4]'),
    (0x252f4, 'cmp', 'r1, #0'),
    (0x252f8, 'addne', 'r0, sp, #0x14'),
    (0x252fc, 'blxne', 'r1'),
    (0x14dec8, 'mov', 'r5, r0'),
    (0x14decc, 'ldr', 'r0, [r5]'),
    (0x163514, 'bl', '#0x16359c'),
    (0x163518, 'movne', 'r2, r5'),
    (0x16351c, 'movne', 'r3, #4'),
    (0x163520, 'movne', 'r1, #0'),
    (0x163524, 'movne', 'r0, #5'),
    (0x163528, 'blne', '#0x14deec'),
    (0x16359c, 'mov', 'r4, lr'),
    (0x1635a0, 'bl', '#0x163128'),
    (0x1635a4, 'ldr', 'r0, [r0, #4]'),
    (0x1635a8, 'cmp', 'r0, #2'),
    (0x14df00, 'stm', 'r1, {r0, r2, r4, ip}'),
    (0x14df34, 'ldr', 'r1, [pc, #0x580]'),
    (0x14df44, 'stm', 'sp, {r1, r2, r4, ip}'),
    (0x14df4c, 'bl', '#0x26330'),
]


def main():
    output = Path(sys.argv[1])
    if output.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for address, mnemonic, operands in ANCHORS:
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        rows.append(row)
    literals = {
        'neighbor_byte_base': (0x14e6c8, 0xc09c1c54),
        'shoot_state_base': (0x16339c, 0xc1434544),
        'shoot_aux_base': (0x163130, 0xc143453c),
        'other_writer_context_base': (0x133100, 0xc151475c),
        'deferred_pointer': (0x163328, 0x1633d4),
        'request_envelope': (0x7d180, 0x7d644),
        'request_queue_sender_handle': (0x26cd4, 0xc14e1258),
        'request_queue_receiver_handle': (0x26a90, 0xc14e1258),
        'special_queue_magic': (0x254fc, 0x80000f00),
        'sender_queue_handle': (0x25530, 0xc14e1248),
        'receiver_queue_handle': (0x252b0, 0xc14e1248),
        'receiver_special_magic': (0x252e4, 0x80000f00),
        'ring_message_id': (0x14df34, 0x2329),
    }
    for label, (address, expected) in literals.items():
        row = im.disasm(address, address + 4)[0]
        assert int(row['literal']['u32'], 16) == expected, (label, row)
    assert im.u32(0x833044 + 15 * 4) == 0x162b18
    direct_aux_setter_callers = im.branch_candidates([0x163130])['0x00163130']
    assert [int(row['vma'], 16) for row in direct_aux_setter_callers] == [0x133114, 0x1633b8]
    data = dict(
        scope='Saved RCDoShooting type 0x22 nonzero neighbor-byte branch, first deferred callback queue, special GUI callback queue, and conditional later ring sender. Static route only; no live reachability or complete transitive-callee proof.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        high_case_table_slot=im.span(0x833044 + 15 * 4, 4),
        direct_aux_setter_callers=direct_aux_setter_callers,
        anchors=rows,
        literals={name: dict(vma=f'0x{address:08x}', value=f'0x{expected:08x}')
                  for name, (address, expected) in literals.items()},
        observations=[
            '0x14e6c8 reads byte c09c1c62, not BLE word C at c09c1c5c.',
            'If that byte is nonzero, 0x162b38 calls 0x163398; zero selects 0x1510a0, outside this deferred-route audit.',
            '0x163398 initializes c1434544 and c143453c+4, then 0x163318 conditionally puts 0x1633d4 at stack request offset +0xc.',
            'Exactly two aligned B/BL immediate instructions target 0x163130 in saved text: 0x1633b8 passes 2, and 0x133114 is reached with r0=0 after a zero-byte check.',
            '0x7d140 forwards 16 bytes from that stack request through 0x26c94 if its local branch at 0x7d170 selects 0x7d17c; envelope callback is 0x7d644.',
            'The first 0x20c-byte queue record has type 0x15 and callback 0x7d644 at +0x208. Consumer 0x26a6c on c14e1258 calls it with record +4 as argument.',
            '0x7d644 uses 0x96ae0 to bind its r0 request pointer to r4. It then reads request +0xc and passes that value as r0 to 0x254e8.',
            '0x254e8 stores the callback in special GUI queue packet +0x94 and queues 0x98 bytes to c14e1248.',
            'Consumer 0x252e0 matches packet magic 0x80000f00; if queue/gates permit and packet +0x94 is nonzero, 0x252fc calls it via blxne with packet +4 as argument.',
            'The callback 0x1633d4 conditionally calls 0x14deec(5,0,event_pointer,4); this sender wraps ID 0x2329 and calls 0x26330.',
        ],
        limitations=[
            'Both callback transports are statically closed but two queue successes and runtime gates are not measured.',
            '0x1633d4 has a state-dependent jump table and may have side effects before the 0x14deec call; these are not exhausted here.',
            'The zero-byte 0x1510a0 path, deep callees of 0x163318/0x7d140, and asynchronous GUI consumer remain open.',
            'Ring/queue delivery and eventual GUI_event[+8] are conditional; prior report on 0x14deec outer zero is cited, not newly reproven by this script.',
        ],
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print('RCDoShooting nonzero branch: deferred request and conditional GUI sender anchors verified')


if __name__ == '__main__':
    main()
