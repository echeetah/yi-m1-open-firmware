#!/usr/bin/env python3
"""SHA-bound static state trace: GUI code zero through dispatcher to descriptor."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x1499c4: ('ldr', 'r0, [r5, #8]'),
    0x1499cc: ('bl', '#0x17a61c'),
    0x1499d4: ('beq', '#0x149c30'),
    0x1499d8: ('bl', '#0x14b858'),
    0x1499e0: ('bne', '#0x149c30'),
    0x1499e8: ('bl', '#0x149554'),
    0x17a61c: ('cmp', 'r0, #0x3b'),
    0x17a624: ('ldrsbne', 'r0, [r1]'),
    0x17a628: ('b', '#0x19ea8'),
    0x19ea8: ('moveq', 'r0, #1'),
    0x14b858: ('ldr', 'r1, [pc, #0x914]'),
    0xf10c: ('ldr', 'r0, [r1]'),
    0x149570: ('ldr', 'r5, [pc, #0x860]'),
    0x149574: ('sub', 'r1, r0, r5'),
    0x149578: ('cmp', 'r1, #0xc'),
    0x14957c: ('bhs', '#0x149624'),
    0x149624: ('b', '#0xe030'),
    0x1499f0: ('ldr', 'r0, [r5, #8]'),
    0x149a0c: ('bleq', '#0x14b62c'),
    0x149a10: ('bl', '#0x3277fc'),
    0x149a14: ('bl', '#0x14982c'),
    0x149a1c: ('poplt', '{r1, r4, r5, r6, r7, pc}'),
    0x327800: ('mov', 'r2, r4'),
    0x327804: ('bl', '#0x191a58'),
    0x191a58: ('mov', 'r1, r5'),
    0x191a5c: ('mov', 'r0, r6'),
    0x149830: ('bl', '#0x18ff1c'),
    0x18ff1c: ('mov', 'r5, r0'),
    0x18ff20: ('mov', 'r7, r1'),
    0x149838: ('bl', '#0x14e55c'),
    0x14e560: ('ldrsb', 'r0, [r1, #2]'),
    0x149840: ('popeq', '{r4, r5, r6, r7, pc}'),
    0x149844: ('ldr', 'r4, [pc, #0x560]'),
    0x149848: ('ldr', 'r2, [r7, #8]'),
    0x14984c: ('ldr', 'r0, [pc, #0x5ac]'),
    0x149860: ('ldrb', 'r1, [r4, #2]'),
    0x149868: ('beq', '#0x149880'),
    0x149870: ('ldr', 'r1, [r3, #0x184]'),
    0x149874: ('ldr', 'r1, [r1]'),
    0x14987c: ('bne', '#0x1498ac'),
    0x149880: ('subs', 'r1, r2, #4'),
    0x149890: ('bls', '#0x1498ac'),
    0x1498a8: ('bne', '#0x149930'),
    0x149930: ('b', '#0x112b38'),
    0x112b38: ('mvn', 'r0, #0'),
    0x1498ac: ('cmp', 'r2, #0x49'),
    0x1498b0: ('bne', '#0x149980'),
    0x149980: ('cmp', 'r2, #0x4a'),
    0x149984: ('bne', '#0x1499b8'),
    0x1499b8: ('b', '#0x56a0'),
    0x56a0: ('mov', 'r0, #0'),
    0x149aa4: ('ldr', 'r1, [r5, #8]'),
    0x149ab0: ('cmp', 'r0, #1'),
    0x149ab4: ('bhi', '#0x149ad8'),
    0x149ad8: ('bl', '#0x14a0c8'),
    0x14a0c8: ('ldr', 'r0, [r5, #8]'),
    0x14a0cc: ('cmp', 'r0, #2'),
    0x149adc: ('bne', '#0x149b40'),
    0x149b40: ('ldr', 'r1, [r5, #8]'),
    0x149b4c: ('bne', '#0x149bec'),
    0x149bec: ('add', 'r0, r7, #0x50'),
    0x149bf4: ('bne', '#0x149c20'),
    0x149c20: ('ldr', 'r0, [r6, #0x184]'),
    0x149c24: ('ldr', 'r2, [r0, #0x414]'),
    0x149c28: ('mov', 'r1, r5'),
    0x149c2c: ('blx', 'r2'),
}


def main():
    dest = Path(sys.argv[1])
    if dest.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands']) == expected,(hex(pc),row)
        anchors.append(row)
    for pc, value in [(0x17a620,0xc09cb14c),(0x14b858,0xc1514a14),
                      (0x149844,0xc15149d8),(0x14e55c,0xc09c1c54),
                      (0x14984c,0x1d01),(0x1499ec,0x10030),
                      (0x149b44,0x800e3)]:
        assert im.disasm(pc,pc+4)[0]['literal']['u32'] == f'0x{value:08x}'
    assert im.u32(0xc09ccc58) == 0x1d00
    assert im.u32(0xc09ccc58+0x414) == 0x186118
    assert ((0-0x400d0)&0xffffffff) >= 0xc
    assert ((0-0x10041)&0xffffffff) > 1

    result=dict(
        scope='Conditional direct code-zero state trace through common GUI dispatcher; no runtime state measurement or exhaustive alias proof.',
        manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
        auditor_sha256=sha(Path(__file__).read_bytes()),
        anchors=anchors,
        state_cases=[
            dict(name='pass',conditions={'GUI_event[+8]':'0','current_descriptor':'c09ccc58 (screen 0x1d00)',
                                         'signed[c09cb14c]':'nonzero','[c1514a14]':'0',
                                         'signed[c09c1c56]':'1 or, if unequal to 1, [c15149da]!=1'},
                 outcome='0x149c20-2c conditionally calls descriptor+0x414=0x186118 with the same event pointer'),
            dict(name='drop_before_dispatch',conditions={'GUI_event[+8]':'0','current_descriptor':'c09ccc58',
                                                         'signed[c09c1c56]':'not 1','[c15149da]':'1'},
                 outcome='0x149880->0x149930->0x112b38 returns -1; 0x149a1c poplt'),
        ],
        windows={
            'entry_gates':im.disasm(0x1499bc,0x149a20),
            'entry_gate_helpers':im.disasm(0x17a61c,0x17a62c)+im.disasm(0x19ea8,0x19eb0)+im.disasm(0x14b858,0x14b860)+im.disasm(0xf10c,0xf114),
            'stack_filter':im.disasm(0x149554,0x149580)+im.disasm(0x149624,0x149628),
            'intermediate_gate':im.disasm(0x14982c,0x1498b4)+im.disasm(0x149980,0x149988)+im.disasm(0x1499b8,0x1499bc),
            'intermediate_helpers':im.disasm(0x18ff1c,0x18ff28)+im.disasm(0x14e55c,0x14e564)+im.disasm(0x112b38,0x112b40)+im.disasm(0x56a0,0x56a8),
            'intermediate_argument_bridge':im.disasm(0x3277fc,0x32780c)+im.disasm(0x191a58,0x191a64),
            'late_dispatch':im.disasm(0x149a20,0x149ac0)+im.disasm(0x149ad8,0x149ae0)+im.disasm(0x149b40,0x149b50)+im.disasm(0x149bec,0x149c34),
            'descriptor':im.span(0xc09ccc58,4),
            'descriptor_callback':im.span(0xc09ccc58+0x414,4),
        },
        limitations=[
            'This models one coherent code-zero screen state and direct branches; helper side effects and alias writes are not excluded.',
            'The current descriptor and RAM gates are not observed on camera.',
            'Passing through descriptor callback does not pass its subsequent 0x400d0-range check or confirmation gates.',
        ])
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print('code zero: pass state to descriptor callback or drop via signed intermediary gate')


if __name__ == '__main__': main()
