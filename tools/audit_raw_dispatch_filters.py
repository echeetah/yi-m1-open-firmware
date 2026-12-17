#!/usr/bin/env python3
"""Read-only A32 audit of the raw c30e/c30f dispatch gates."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = [
    (0x1ddc4, 'ldr', 'r1, [pc, #0x144]', 0x440914),
    (0x1ddd0, 'orr', 'r0, r4, #0xc300'),
    (0x1ddd4, 'bl', '#0x10d8a0'),
    (0x1ddd8, 'bl', '#0x1dc18'),
    (0x1dc54, 'bl', '#0x1b8d8'),
    (0x1dc5c, 'bne', '#0x1ddb0'),
    (0x1b8ec, 'ldr', 'r1, [pc, #0xb78]', 0xc14c7b3b),
    (0x1b8f4, 'bl', '#0xf6e48'),
    (0x1b8f8, 'ldrbeq', 'r0, [r4, #2]'),
    (0x1b900, 'beq', '#0x1ba08'),
    (0x1ba08, 'mov', 'r0, #0'),
    (0xf6e48, 'ldrb', 'r0, [r1]'),
    (0xf6e4c, 'cmp', 'r0, #0'),
    (0x1dc8c, 'bl', '#0x1bb0c'),
    (0x1dc94, 'beq', '#0x1ddb0'),
    (0x1bb14, 'bl', '#0xf880'),
    (0x355a20, 'mov', 'r4, #0'),
    (0x355a24, 'mov', 'r5, r0'),
    (0x1bb18, 'cmp', 'r0, #1'),
    (0x1bb1c, 'bne', '#0x1bbf8'),
    (0xf880, 'mov', 'r0, #0'),
    (0xf884, 'bx', 'lr'),
    (0x1bbf8, 'b', '#0xee7c'),
    (0xee7c, 'mov', 'r0, r4'),
    (0x1dce0, 'bl', '#0x1bbfc'),
    (0x1bc00, 'ldr', 'r6, [pc, #0x8a4]', 0xc14e1114),
    (0x1bc08, 'ldr', 'r1, [r6, #4]'),
    (0x1bc0c, 'mvn', 'r0, #0'),
    (0x1bc14, 'beq', '#0x1bc60'),
    (0x1dcf0, 'bl', '#0xad0f4'),
    (0xad100, 'bl', '#0xacf20'),
    (0xad104, 'cmn', 'r0, #1'),
    (0xad108, 'popeq', '{r4, r5, r6, pc}'),
    (0xacf24, 'ldr', 'r1, [pc, #0x3d8]', 0xc14c76df),
    (0xacf2c, 'bl', '#0xb21bc'),
    (0xacf30, 'bne', '#0xacf98'),
    (0xacf34, 'mov', 'r0, #2'),
    (0xacf38, 'bl', '#0xab97c'),
    (0xacf40, 'beq', '#0xacf98'),
    (0xacf98, 'b', '#0x1671c'),
    (0x1671c, 'mvn', 'r0, #0'),
    (0x1dd00, 'bl', '#0x1bce8'),
    (0x1bcf0, 'bl', '#0xa5070'),
    (0x1bd00, 'mvn', 'r4, #0'),
    (0x1bd0c, 'cmp', 'r6, #1'),
    (0x1bd10, 'cmpne', 'r6, #3'),
    (0x1bd14, 'bne', '#0x1bf5c'),
    (0x1bf5c, 'mov', 'r0, r4'),
    (0xa5070, 'ldr', 'r1, [pc, #0xbf8]', 0xc1510444),
    (0xf10c, 'ldr', 'r0, [r1]'),
    (0x1dd10, 'bl', '#0xd82d0'),
    (0xd82d4, 'bl', '#0x34038'),
    (0x34038, 'mov', 'r4, #1'),
    (0x3b650, 'push', '{r4, r5, lr}'),
    (0x3b68c, 'moveq', 'r4, #1'),
    (0x3b690, 'b', '#0xee7c'),
    (0xd82dc, 'ldr', 'r6, [pc, #0x334]', 0xc140e8f4),
    (0xd82e0, 'cmp', 'r0, #0'),
    (0xd82f4, 'beq', '#0xd8368'),
    (0xd8310, 'beq', '#0xd8368'),
    (0xd832c, 'beq', '#0xd8368'),
    (0xd8348, 'beq', '#0xd8368'),
    (0xd8364, 'bne', '#0xd83ac'),
    (0xd8368, 'ldr', 'r1, [pc, #0x2b8]', 0xc30e),
    (0xd836c, 'bl', '#0xd8738'),
    (0xd8370, 'bls', '#0xd83a8'),
    (0xd83a8, 'mov', 'r4, #0'),
    (0xd83ac, 'b', '#0x11b98'),
    (0xd8738, 'subs', 'r0, r5, r1'),
    (0xd873c, 'subs', 'r0, r0, #1'),
    (0x11b98, 'mov', 'r0, r4'),
    (0xd4d00, 'ldr', 'r1, [pc, #-0x2d4]', 0xc14c7b34),
    (0xd4d04, 'ldrb', 'r0, [r1]'),
    (0xd4d08, 'ldr', 'r2, [pc, #0x9b4]', 0xc140e8f4),
    (0xd4d0c, 'subs', 'r0, r0, #1'),
    (0xd4d10, 'ldreq', 'r1, [pc, #0x9b0]', 0xd5d24),
    (0xd4d18, 'poplo', '{r4, pc}'),
    (0xd4d24, 'ldrlo', 'r1, [pc, #0x9a4]', 0xd0cd0),
    (0xd4d28, 'ldreq', 'r1, [pc, #0x9a4]', 0xd610c),
    (0xd4d44, 'popne', '{r4, pc}'),
    (0xd4d4c, 'str', 'r1, [r2]'),
    (0x1dd28, 'bl', '#0x1bf64'),
    (0x1bf68, 'mvn', 'r4, #0'),
    (0x1bf6c, 'bl', '#0x10a474'),
    (0x10a478, 'mov', 'r5, r0'),
    (0x10a47c, 'bl', '#0x11b02c'),
    (0x11b02c, 'mov', 'r1, #0'),
    (0x11b030, 'mov', 'r0, r1'),
    (0x82c30, 'ldr', 'r2, [pc, #0x588]', 0xc150f56c),
    (0x82c34, 'cmp', 'r0, #1'),
    (0x82c38, 'streq', 'r1, [r2]'),
    (0x82c3c, 'ldr', 'r0, [r2]'),
    (0x1bf70, 'bl', '#0x82c30'),
    (0x1bf74, 'cmp', 'r0, #2'),
    (0x1bf7c, 'ldr', 'r1, [pc, #0x570]', 0xc14c7b1c),
    (0x1bf80, 'bl', '#0xf6e48'),
    (0x1bf84, 'beq', '#0x1c054'),
    (0x1c054, 'b', '#0xee7c'),
    (0x1dd38, 'bl', '#0x1d730'),
    (0x1d760, 'bl', '#0x1cfd8'),
    (0x1b9b4, 'bl', '#0xf6e3c'),
    (0x1ba3c, 'bl', '#0xf6e3c'),
    (0xf6e3c, 'mov', 'r0, #0'),
    (0xf6e40, 'strb', 'r0, [r1]'),
]


def main():
    path = Path(sys.argv[1])
    if path.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    rows = []
    for a, mnemonic, operands, *literal in ANCHORS:
        row = im.disasm(a, a + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), row
        if literal:
            assert int(row['literal']['u32'], 16) == literal[0], row
        rows.append(row)
    template = im.span(0x440914, 32)
    assert bytes.fromhex(template['bytes_hex']) == bytes(32)
    # One local *conditional* witness. Runtime reachability and indirect effects
    # are deliberately not inferred from these inequalities.
    for raw in (0xc30e, 0xc30f):
        assert raw != 0xcb6d
        assert (raw - 0xc30e - 1) & 0xffffffff == (0xffffffff if raw == 0xc30e else 0)
    special_handlers = [0xd7d0c, 0xd8004, 0xd8030, 0xd8174, 0xd854c]
    candidate_handler_values = [0xd5d24, 0xd0cd0, 0xd610c]
    assert not set(candidate_handler_values) & set(special_handlers)
    out = {
        'scope': 'Conditional raw c30e/c30f path through 1dc18 filters up to call 1cfd8; no runtime claim.',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'zero_template': template,
        'special_handler_values': [f'0x{x:08x}' for x in special_handlers],
        'conditional_direct_writer_values': [f'0x{x:08x}' for x in candidate_handler_values],
        'local_witness': {
            'raw': ['0xc30e', '0xc30f'], 'c14c7b3b': 0,
            'c14e1118': 0, 'c14c76df': 0, 'c1510dca': 0,
            'c1510444': 0, 'c140e8f4': '0x000d5d24',
            'c150f56c': 0, 'c14c7b1c': 0,
            'meaning': 'Values at each read; conditional compatibility, not a proved reachable initial RAM snapshot.'
        },
        'windows': {
            'raw_dispatch': im.disasm(0x1dc18, 0x1dd5c),
            'first_filter': im.disasm(0x1b8d8, 0x1b904) + im.disasm(0x1ba00, 0x1ba10),
            'second_filter': im.disasm(0x1bb0c, 0x1bb28) + im.disasm(0x1bbec, 0x1bc00),
            'handler_filter': im.disasm(0xd82d0, 0xd83b0),
            'handler_writer': im.disasm(0xd4d00, 0xd4d68),
            'last_filter': im.disasm(0x1bf64, 0x1bf88) + im.disasm(0x1c050, 0x1c058),
            'next_receiver': im.disasm(0x1d730, 0x1d768),
        },
    }
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n')
    print(f'checked {len(rows)} A32 anchors; output {path}')


if __name__ == '__main__':
    main()
