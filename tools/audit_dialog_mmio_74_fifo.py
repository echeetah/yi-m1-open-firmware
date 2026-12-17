#!/usr/bin/env python3
"""Read-only, bounded A32 audit of the IRQ 0x52 / command 0x74 FIFO producer."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x2fda34, 'ldr', 'ip, [pc, #0x2c8]'),
    (0x2fda3c, 'stm', 'sp, {r5, ip}'),
    (0x2fda40, 'mov', 'r1, sp'),
    (0x2fda44, 'mov', 'r0, #0x52'),
    (0x2fda48, 'bl', '#0x51c8'),
    (0x51f4, 'ldr', 'r4, [r7, #4]'),
    (0x2fdb70, 'ldr', 'r2, [pc, #0x194]'),
    (0x2fdb74, 'ldr', 'r4, [r2, #4]'),
    (0x2fdb98, 'ldr', 'ip, [r2, #0x14]'),
    (0x2fdba0, 'strb', 'ip, [r3, r0]'),
    (0x2fdcb8, 'tst', 'r4, #0x10'),
    (0x2fdcbc, 'ldrne', 'r1, [pc, #0x54]'),
    (0x2fdcc0, 'ldrne', 'r0, [r1]'),
    (0x2fdcc4, 'movne', 'r1, #4'),
    (0x2fdcc8, 'blne', '#0x19580c'),
    (0x2f6ac8, 'bl', '#0xf5fe0'),
    (0xf5fe4, 'tst', 'r0, #4'),
    (0x2f6adc, 'bl', '#0x2fcfd0'),
    (0x2fcfe0, 'ldr', 'r0, [r0, #0x3b8]'),
    (0x2fcfe4, 'tst', 'r0, #1'),
    (0x2fd008, 'strb', 'r0, [sp, #2]'),
    (0x2fd010, 'strb', 'r0, [sp, #3]'),
    (0x2fd018, 'bl', '#0x2f6fc0'),
    (0x2f6fc8, 'bl', '#0x2fda54'),
    (0x2f6fd4, 'b', '#0x2fdac4'),
    (0x2fdd30, 'mov', 'r4, r0'),
    (0x192b1c, 'mov', 'r0, r4'),
    (0x3403c, 'mov', 'r5, r0'),
    (0x2fda7c, 'orr', 'r1, r2, r1, lsl #4'),
    (0x2fda80, 'strb', 'r1, [r5]'),
    (0x2fdaa4, 'ldr', 'r1, [pc, #0x260]'),
    (0x2fdaac, 'str', 'r4, [r1, #0x24]'),
    (0x2fdab4, 'str', 'r2, [r1]'),
    (0x2fdabc, 'str', 'r2, [r1, #0x10]'),
    (0x2fdb0c, 'ldrsh', 'r0, [r1]'),
    (0x2fdb10, 'bl', '#0x3fa4fc'),
    (0x3fa4fc, 'cmp', 'r0, #0'),
    (0x2fdb14, 'bne', '#0x2fdb50'),
    (0x2fdb24, 'ldrb', 'r0, [r6, #4]'),
    (0x2fdb30, 'strb', 'r1, [r5, #2]'),
    (0x2fdb38, 'strb', 'r0, [r5, #3]'),
    (0x2fdb3c, 'ldrb', 'r0, [r6, #5]'),
    (0x2fdb40, 'strb', 'r0, [r5, #4]'),
    (0x2fdb44, 'ldrb', 'r0, [r6, #6]'),
    (0x2fdb48, 'strb', 'r0, [r5, #5]'),
    (0x2fdc0c, 'cmp', 'r6, #0x74'),
    (0x2fdc10, 'strbne', 'r6, [r3]'),
    (0x2fdc28, 'cmp', 'r6, #0x80'),
    (0x2fdc30, 'strbhs', 'r6, [r3, r0]'),
    (0x2fd024, 'orr', 'r2, r1, r0, lsl #4'),
    (0x2fd028, 'cmp', 'r2, #0x11'),
    (0x2fd02c, 'bne', '#0x2fd078'),
    (0x2fd03c, 'ands', 'r2, r3, #8'),
    (0x2fd044, 'andne', 'r3, r3, #0xf7'),
    (0x2fd050, 'ldrh', 'ip, [r8, #0x98]'),
    (0x2fd05c, 'beq', '#0x2fd094'),
    (0x2fd064, 'orr', 'ip, ip, r2'),
    (0x2fd068, 'strb', 'ip, [sp, #4]'),
    (0x2fd078, 'ldrb', 'r3, [sp, #5]'),
    (0x2fd07c, 'ldrb', 'r2, [sp, #4]'),
    (0x2fd080, 'bl', '#0x2f6070'),
    (0x2f608c, 'tst', 'r5, #8'),
    (0x2f609c, 'cmp', 'r6, r5, lsl #16'),
    (0x2f60a0, 'bne', '#0x2f612c'),
    (0x2f6104, 'cmp', 'r5, #0x40'),
    (0x2f6110, 'strblo', 'r2, [ip, #0x10]'),
    (0x2f6114, 'strblo', 'r3, [ip, #0x11]'),
]


def case(header, data, tail, obj_byte, aux_halfword, fifo_flag, status=0, count=0):
    """Only the checked local predicates; this is not a guest execution trace."""
    if status != 0:
        data, tail = 0, 0  # initialized stack bytes are not replaced
        header = 0x74
    hi, lo = header >> 4, header & 15
    if header == 0x11:
        bit3 = obj_byte & 8
        other = obj_byte & 0xf7
        if aux_halfword == 0 or other == 0:
            return dict(enqueued=False, match=False, reason='0x11 local guard')
        data |= bit3
    admitted = bool(fifo_flag & 8) or (hi, lo) == (1, 1)
    enqueued = admitted and count < 0x40
    return dict(enqueued=enqueued, match=enqueued and data in (0x80, 0xc0) and tail == 0x54,
                fifo_bytes_2_3=f'{data:02x} {tail:02x}',
                reason='local FIFO and source-byte predicates')


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, mnemonic, operands in ANCHORS:
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        anchors.append(row)
    literals = {0x2fda34:0x2fdb6c, 0x2fdaa4:0x3008c100,
                0x2fdb70:0x3008c100, 0x2fd04c:0x85bc58,
                0x2f6094:0x01010000}
    for pc, value in literals.items():
        assert im.disasm(pc, pc + 4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert im.branch_candidates([0x2fcfd0])['0x002fcfd0'][0]['vma'] == '0x002f6adc'
    assert len(im.branch_candidates([0x2fcfd0])['0x002fcfd0']) == 1
    cases = {
        'header_11_first_01_raw_8054':case(0x11,0x80,0x54,0x01,1,0),
        'header_11_first_09_sets_bit3':case(0x11,0x80,0x54,0x09,1,0),
        'header_11_first_08_clears_to_zero':case(0x11,0x80,0x54,0x08,1,0),
        'header_11_aux_zero':case(0x11,0x80,0x54,0x01,0,0),
        'header_21_fifo_flag_8':case(0x21,0xc0,0x54,0x00,0,8),
        'header_21_fifo_flag_0':case(0x21,0xc0,0x54,0x00,0,0),
        'status_nonzero':case(0x11,0x80,0x54,0x01,1,0,status=1),
        'fifo_full':case(0x11,0x80,0x54,0x01,1,0,count=0x40),
    }
    assert [k for k,v in cases.items() if v['match']] == [
        'header_11_first_01_raw_8054', 'header_21_fifo_flag_8']
    result = dict(
        scope='Static A32 IRQ 0x52 / MMIO command 0x74 to FIFO producer 2fd080; conditional byte/state chain only, no camera observation.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors, literal_values={f'0x{k:08x}':f'0x{v:08x}' for k,v in literals.items()},
        bounded_direct_caller_2fcfd0=im.branch_candidates([0x2fcfd0])['0x002fcfd0'],
        case_matrix=cases,
        windows={
            'irq_registration':im.disasm(0x2fda18,0x2fda4c)+im.disasm(0x51c8,0x5228),
            'irq_handler':im.disasm(0x2fdb6c,0x2fdcd0),
            'task_event':im.disasm(0x2f6a6c,0x2f6ae0)+im.disasm(0xf5fe0,0xf5fec),
            'producer':im.disasm(0x2fcfd0,0x2fd0a4),
            'command':im.disasm(0x2f6fc0,0x2f6fd8)+im.disasm(0x2fda54,0x2fdac4),
            'pointer_helpers':im.disasm(0x2fdd2c,0x2fdd3c)
                              +im.disasm(0x192b1c,0x192b28)
                              +im.disasm(0x34038,0x34044),
            'response_copy':im.disasm(0x2fdac4,0x2fdb6c),
            'fifo':im.disasm(0x2f6070,0x2f6130),
        },
        limitations=[
            'No observed MMIO response of 11 80 54 or another admitted header plus 80/c0 54.',
            'IRQ registration and static branches do not prove successful scheduling, controller response, or live object state.',
            'The local case matrix is a predicate check, not execution or emulation of firmware.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('MMIO 0x74: registered IRQ 0x52, event bit 4, conditional FIFO 80/c0 54 producer')


if __name__ == '__main__':
    main()
