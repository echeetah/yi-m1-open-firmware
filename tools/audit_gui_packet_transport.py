#!/usr/bin/env python3
"""Bounded read-only audit of the 18-byte GUI input packet's lower transport."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x323838: ('mov', 'r0, r7'),
    0x32383c: ('bl', '#0x322c64'),
    0x322c80: ('mov', 'r1, sp'),
    0x322c84: ('mov', 'r2, #0x12'),
    0x322c88: ('mov', 'r0, #0'),
    0x322c8c: ('bl', '#0x322b80'),
    0x322b8c: ('strb', 'r3, [sp, #0x14]'),
    0x322b9c: ('mov', 'ip, #5'),
    0x322ba0: ('str', 'ip, [sp, #0x18]'),
    0x322bac: ('mov', 'ip, r1'),
    0x322bb0: ('mov', 'lr, r2'),
    0x322bb4: ('stm', 'sp, {r0, r3, ip, lr}'),
    0x322bb8: ('bl', '#0x22b804'),
    0x322bbc: ('bl', '#0x323984'),
    0x322bc0: ('bl', '#0x22b84c'),
    0x22b84c: ('b', '#0x22c798'),
    0x22c7ac: ('bl', '#0x22c614'),
    0x22c7b8: ('ldr', 'r0, [r1, r0, lsl #2]'),
    0x22c7d8: ('stm', 'sp, {r0, r2}'),
    0x22c820: ('ldr', 'r0, [r5, #8]'),
    0x22c828: ('ldr', 'r0, [r5, #0xc]'),
    0x22c850: ('add', 'r0, sp, #0x54'),
    0x22c854: ('bl', '#0x22ad0c'),
    0x22c868: ('bl', '#0x22ad90'),
    0x22adac: ('ldm', 'r1, {r0, r2, r3, r7, sb}'),
    0x22ae74: ('bl', '#0x22c228'),
    0x22aed4: ('bl', '#0x22c290'),
    0x22af50: ('bl', '#0x22c228'),
    0x22af8c: ('bl', '#0x22c304'),
    0x22c23c: ('bl', '#0x22c394'),
    0x22c248: ('orr', 'r0, r7, r0, lsl #1'),
    0x22c24c: ('str', 'r0, [r6, #0xc]'),
    0x22c2a8: ('bl', '#0x22c394'),
    0x22c2b4: ('str', 'sl, [r5, #0xc]'),
    0x22c31c: ('bl', '#0x22c394'),
    0x22c388: ('strbeq', 'r0, [fp]'),
    0x22c394: ('cmp', 'r0, #3'),
    0x22c3a0: ('ldrls', 'r0, [r1, r0, lsl #2]'),
    0x322c98: ('ldrb', 'r0, [sp]'),
    0x322ccc: ('asr', 'r1, r1, #4'),
    0x322cf0: ('ldrb', 'r0, [sp, #6]'),
    0x322d28: ('strh', 'r1, [r5, #0xa]'),
}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc+4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        anchors.append(row)
    assert im.disasm(0x22c398, 0x22c39c)[0]['literal']['u32'] == '0x00840a54'
    banks = [im.u32(0x840a54+4*i) for i in range(4)]
    assert banks == [0x21100000, 0x21100400, 0x21101000, 0x21101400]
    assert im.u32(0x840afc+4) == 0x37
    # 322b80 sets S+0x24=1. 22c614 reads it as the controller index,
    # then 22c394 maps this index through the four-bank table.
    assert im.disasm(0x22c678, 0x22c67c)[0]['operands'] == 'r0, [r5, #0x10]'
    assert im.disasm(0x22c67c, 0x22c680)[0]['operands'] == 'r0, [r4]'
    result = dict(
        scope='Saved A32 transport for one 18-byte GUI input packet; no device execution or whole-program source claim.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        controller_bank_table=im.span(0x840a54,16),
        selected_bank='0x21100400',
        request=dict(register_or_command_word='0x00000000', transfer_setup_words=['0x00000000','0x00000001','caller_buffer','0x00000012'],
                     bus_config_byte_0x14=1, timeout_or_parameter_0x18=5,
                     index_word_0x24=1, mode_word_0x28=0),
        windows={
            'caller': im.disasm(0x323820,0x323870),
            'packet_parser': im.disasm(0x322c64,0x322d48),
            'request': im.disasm(0x322b80,0x322bc8),
            'adapter': im.disasm(0x22c798,0x22c87c),
            'descriptor_copy': im.disasm(0x22ad0c,0x22ad90),
            'transfer': im.disasm(0x22ad90,0x22afb8),
            'start': im.disasm(0x22c228,0x22c290),
            'write_byte': im.disasm(0x22c290,0x22c304),
            'read_byte': im.disasm(0x22c304,0x22c394),
            'bank_lookup': im.disasm(0x22c394,0x22c3a8),
            'bank_setup': im.disasm(0x22c614,0x22c688),
        },
        limitations=[
            'MMIO bank and read sequence show a controller-mediated serial transaction, but no local datasheet identifies the external chip conclusively.',
            'The packet parser handles coordinate-like fields; calling the device a touchscreen is an inference, not independent runtime identification.',
            'This path does not identify a physical button code or prove that event 0x400d0/1 reaches dialog 0x1d00.',
            'No negative whole-program claim about other input producers follows from this one route.',
        ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('18-byte GUI packet: saved request -> controller-mediated read via MMIO bank 0x21100400')


if __name__=='__main__': main()
