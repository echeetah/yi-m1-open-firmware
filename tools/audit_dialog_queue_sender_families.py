#!/usr/bin/env python3
"""Read-only census of direct pointer sends into the three queue pairs."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


FAMILIES = (
    # sender, mode-zero handle, mode-nonzero handle, send call, source slot,
    # direct caller sites
    (0x2d8ddc, 0xc09d9a38, 0xc09d9a84, 0x2d8e80, 0x24,
     (0x2d5994, 0x2d5a08)),
    (0x2d8e98, 0xc09d9a58, 0xc09d9a88, 0x2d8f44, 4,
     (0x2d5ed0, 0x2d6210, 0x2d6604, 0x2d6714, 0x2d99c0, 0x2d9a7c)),
    (0x2d8f58, 0xc09d9a5c, 0xc09d9a8c, 0x2d9004, 4,
     (0x2d6f8c, 0x2d791c)),
)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    branches = im.branch_candidates([row[0] for row in FAMILIES])
    rows = []
    for sender, h0, h1, send, slot, expected in FAMILIES:
        actual = tuple(int(x['vma'], 16) for x in branches[f'0x{sender:08x}'])
        assert actual == expected, (hex(sender), actual)
        call = im.disasm(send, send + 4)[0]
        assert call['mnemonic'] == 'bl' and call['operands'] == '#0x1960e8'
        source = im.disasm(send - 0x10, send)[0]
        assert source['operands'] == f'r1, sp, #{slot}' if slot == 4 else source['operands'] == f'r1, sp, #0x{slot:x}'
        handles = []
        for handle in (h0, h1):
            assert im.u32(handle) == 0xffffffff
            handles.append(im.span(handle, 4))
        rows.append(dict(sender=f'0x{sender:08x}', handles=handles,
                         source_slot=f'sp+0x{slot:x}',
                         source_and_send=im.disasm(send - 0x14, send + 0xc),
                         body=im.disasm(sender, send + 0x14),
                         direct_calls=[im.disasm(pc - 0x18, pc + 8)
                                       for pc in actual]))
    result = dict(scope='Three direct sender families, ten direct A32 caller sites, four-byte pointer send to selected queue. Runtime delivery, indirect callers, pointer alias and full upstream provenance unproved.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  families=rows,
                  queue_api_copy=im.disasm(0x1960e8,0x196128)
                      + im.disasm(0x1961d4,0x19625c),
                  third_family_mode_sources={
                      '0x2d6f8c': im.disasm(0x2d67f8,0x2d6848),
                      '0x2d791c': im.disasm(0x2d70dc,0x2d7130),
                  },
                  direct_branches=branches)
    mode_anchors = {
        0x2d681c: ('cmp','r7, r0'),
        0x2d6820: ('movne','r5, #1'),
        0x2d682c: ('moveq','r5, #0'),
        0x2d7100: ('cmp','r6, r0'),
        0x2d7104: ('movne','r4, #1'),
        0x2d7110: ('moveq','r4, #0'),
    }
    for pc, expected in mode_anchors.items():
        row = im.disasm(pc,pc+4)[0]
        assert (row['mnemonic'],row['operands']) == expected,(hex(pc),row)
    assert im.disasm(0x2d680c,0x2d6810)[0]['literal']['u32'] == '0xc09d9878'
    assert im.disasm(0x2d70f4,0x2d70f8)[0]['literal']['u32'] == '0xc09d987c'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('three sender families, ten direct call sites, six selected handles')


if __name__ == '__main__':
    main()
