#!/usr/bin/env python3
"""Read-only A32 anchor audit for the sole direct queue-init configuration."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x327354: ('sub', 'sp, sp, #0x218'),
    0x327358: ('mov', 'r0, sp'),
    0x32735c: ('mov', 'r1, #0x86'),
    0x327360: ('bl', '#0x18df70'),
    0x3273fc: ('mov', 'r0, #8'),
    0x327400: ('bl', '#0x133c54'),
    0x133c54: ('mov', 'r2, r0'),
    0x133c58: ('mov', 'r3, r0'),
    0x133c5c: ('mov', 'pc, lr'),
    0x327404: ('mov', 'ip, r0'),
    0x327408: ('mov', 'lr, #0x200'),
    0x32740c: ('add', 'r1, sp, #0x12c'),
    0x327410: ('stm', 'r1, {r0, r2, r3, ip, lr}'),
    0x327414: ('mov', 'r1, r0'),
    0x327418: ('add', 'lr, sp, #0x140'),
    0x32741c: ('stm', 'lr, {r0, r1, r2, r3, ip}'),
    0x327444: ('add', 'r0, sp, #0x164'),
    0x327448: ('stm', 'r0, {r1, r2, r3, ip, lr}'),
    0x32744c: ('add', 'r0, sp, #0x188'),
    0x327450: ('mov', 'r1, #0x5c'),
    0x327454: ('bl', '#0x18e000'),
    0x32745c: ('add', 'r0, sp, #0x1e4'),
    0x327460: ('mov', 'r2, #0x34'),
    0x327464: ('bl', '#0x18dbb0'),
    0x327470: ('mov', 'r0, sp'),
    0x327484: ('bl', '#0x245d14'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, (mnemonic, operands) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        anchors.append(row)
    assert im.branch_candidates([0x245d14])['0x00245d14'][0]['vma'] == '0x00327484'
    assert len(im.branch_candidates([0x245d14])['0x00245d14']) == 1
    for address in (0xc09d9a38, 0xc09d9a58, 0xc09d9a5c,
                    0xc09d9a84, 0xc09d9a88, 0xc09d9a8c):
        assert im.u32(address) == 0xffffffff
    # The initialized buffer is 0x86 words = 0x218 bytes. Later explicit
    # writes end at +0x174 before the three questioned words +0x178..+0x180;
    # the following memset starts at +0x188. The copy at +0x1e4 lies higher.
    result = dict(scope='One direct 0x327484 initializer caller: saved code constructs config +0x12c/+0x14c/+0x150 as 8 and leaves +0x178/+0x17c/+0x180 at zero after a 0x218-byte clear, within this path. Indirect callers and live effects not excluded.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  anchors=anchors,
                  helper_zero_words=im.disasm(0x18df70, 0x18e000),
                  helper_set_pair=im.disasm(0x133c54, 0x133c60),
                  helper_forward_zero=im.disasm(0x18e000, 0x18e00c),
                  direct_caller=im.disasm(0x327350, 0x32748c),
                  derived_fields={
                      '0x12c': 8, '0x14c': 8, '0x150': 8,
                      '0x178': 0, '0x17c': 0, '0x180': 0,
                  })
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('sole direct bootstrap config: 8,8,8,0,0,0')


if __name__ == '__main__':
    main()
