#!/usr/bin/env python3
"""Read-only local producer trace for two 0x2d9018 queue modes."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0x2d57a4: ('bl', '#0x2d91fc'),
    0x2d57a8: ('mov', 'r4, r0'),
    0x2d57b0: ('mov', 'r5, r4'),
    0x2d5814: ('bl', '#0x2d91fc'),
    0x2d581c: ('mov', 'r6, r0'),
    0x2d5824: ('mov', 'r7, r6'),
    0x2d58c4: ('mov', 'r4, r5'),
    0x2d5928: ('mov', 'r6, r7'),
    0x2d598c: ('mov', 'r1, r4'),
    0x2d5990: ('mov', 'r0, #0'),
    0x2d5994: ('bl', '#0x2d8ddc'),
    0x2d5a00: ('mov', 'r1, r6'),
    0x2d5a04: ('mov', 'r0, #1'),
    0x2d5a08: ('bl', '#0x2d8ddc'),
    0x2d8ddc: ('push', '{r1, r4, r5, lr}'),
    0x2d8de0: ('sub', 'sp, sp, #0x24'),
    0x2d8de8: ('ldreq', 'r1, [pc, #0x914]'),
    0x2d8dec: ('ldrne', 'r1, [pc, #0x914]'),
    0x2d8df0: ('ldr', 'r4, [r1]'),
    0x2d8e00: ('add', 'r1, sp, #4'),
    0x2d8e04: ('bl', '#0x3690'),
    0x2d8e70: ('add', 'r1, sp, #0x24'),
    0x2d8e74: ('mov', 'r0, r4'),
    0x2d8e7c: ('mov', 'r2, #4'),
    0x2d8e80: ('bl', '#0x1960e8'),
    0x196108: ('mov', 'fp, r1'),
    0x19610c: ('subs', 'r5, r2, #0'),
    0x1961e8: ('ldr', 'r0, [r7, #0x3c]'),
    0x1961ec: ('mov', 'r1, fp'),
    0x1961f0: ('bl', '#0x18dbb0'),
    0x196248: ('mov', 'r2, r5'),
    0x19624c: ('mov', 'r1, fp'),
    0x196254: ('bl', '#0x195d94'),
    0x36e8: ('mov', 'r0, r6'),
    0x36ec: ('mov', 'r1, #8'),
    0x36f0: ('bl', '#0x18df70'),
    0x3768: ('str', 'r0, [r6, #0x1c]'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = []
    for pc, expected in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        anchors.append(row)
    assert im.disasm(0x2d8de8, 0x2d8dec)[0]['literal']['u32'] == '0xc09d9a38'
    assert im.disasm(0x2d8dec, 0x2d8df0)[0]['literal']['u32'] == '0xc09d9a84'
    calls = im.branch_candidates([0x2d8ddc])['0x002d8ddc']
    assert [int(x['vma'],16) for x in calls] == [0x2d5994, 0x2d5a08]
    result = dict(scope='Two direct 0x2d8ddc callers in 0x2d5744 pass 0x2d91fc-derived pointers by value into selected queue. 0x3690 clears/writes [sp+4,sp+0x20], not preserved r1 at sp+0x24. Send conditional on runtime handle and queue state; indirect producers not excluded.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  anchors=anchors,
                  producer_object_origins=im.disasm(0x2d57a0,0x2d5830)
                      + im.disasm(0x2d58b8,0x2d58d0)
                      + im.disasm(0x2d591c,0x2d5934),
                  producer_calls=im.disasm(0x2d5978,0x2d59a0)
                      + im.disasm(0x2d59ec,0x2d5a10),
                  queue_send_function=im.disasm(0x2d8ddc,0x2d8e98),
                  status_helper=im.disasm(0x3690,0x37b4),
                  queue_api_copy_branches=im.disasm(0x1960e8,0x196128)
                      + im.disasm(0x1961d4,0x19625c),
                  object_address_function=im.disasm(0x2d91e4,0x2d9264),
                  two_direct_producer_call_sites=calls)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('two direct queue sends carry 0x2d91fc-derived object pointers')


if __name__ == '__main__':
    main()
