#!/usr/bin/env python3
"""Read-only direct branch scan of the 45 saved HTTP RC handlers."""
import json
import sys
from pathlib import Path

from trusted_image import Image, sha


TARGETS = (0x1862fc, 0x14deec, 0x14e3ac, 0x185be8,
           0x185f70, 0x14fe54, 0x150064, 0x14f938, 0x186000)


def branch_target(address, word):
    if word & 0x0e000000 != 0x0a000000:
        return None
    imm = word & 0xffffff
    if imm & 0x800000:
        imm -= 0x1000000
    return (address + 8 + imm * 4) & 0xffffffff


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    handlers = []
    for index in range(45):
        pair = 0x6b86ac + 8 * index
        name_ptr, address = im.u32(pair), im.u32(pair + 4)
        handlers.append({'index': index, 'pair': im.span(pair, 8),
                         'name_pointer': f'0x{name_ptr:08x}',
                         'name': im.string(name_ptr),
                         'handler': f'0x{address:08x}'})
    assert handlers[40]['name'] == 'RCVideoFormatSet'
    assert handlers[40]['handler'] == '0x0015641c'
    starts = [int(row['handler'], 16) for row in handlers]
    assert starts == sorted(starts)
    hits, control = [], []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index < 44 else 0x156700
        for address in range(start, end, 4):
            target = branch_target(address, im.u32(address))
            if target is None:
                continue
            if address == 0x156468 and target == 0x156a68:
                control.append(im.disasm(address, address + 4)[0])
            if target in TARGETS:
                hits.append({'handler_index': index,
                             'instruction': im.disasm(address, address + 4)[0],
                             'target': f'0x{target:08x}'})
    assert len(control) == 1
    assert not hits, hits
    result = {'scope': 'Only direct aligned A32 B/BL encodings in the 45 bounded handler entry windows; not a transitive call graph or indirect callback census',
              'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
              'tool_sha256': sha(Path(__file__).read_bytes()),
              'handlers': handlers,
              'end_bound_exclusive': '0x00156700',
              'target_vmas': [f'0x{x:08x}' for x in TARGETS],
              'positive_control': control,
              'direct_hits': hits}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(handlers)} handlers, {len(control)} positive controls, {len(hits)} direct target hits')


if __name__ == '__main__':
    main()
