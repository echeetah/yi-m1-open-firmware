#!/usr/bin/env python3
"""Assert selected raw bytes for the static pairing-dialog route; never run firmware."""
import json
from pathlib import Path
from trusted_image import Image, sha

CHECKS = {
    0x149c20: '840196e5',  # current screen descriptor
    0x149c24: '142490e5',  # callback slot +0x414
    0x149c2c: '32ff2fe1',  # blx r2
    0x186124: '04209ce5',  # dialog state
    0x186140: '030052e1',  # event condition
    0x186144: 'adffff1b',  # conditional call 0x186000
    0x186054: 'c5ffffeb',  # call 0x185f70
    0x185f78: 'fbb7faeb',  # load/test mode through 0x33f6c
    0x185f90: '0e00002a',  # only mode 1 reaches candidate accept branch
    0x185fdc: '9d0f06eb',  # compare pending value through 0x309e58
    0x185fe0: '0100a003',  # moveq r0, #1
    0x185fe4: '9a27ff0b',  # bleq 0x14fe54
    0x309e58: '000094e5',  # loads pending value
    0x14fe68: '3c0086e5',  # RAM context write
    0x15005c: '240086e5',  # RAM state write
}

def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    im = Image()
    assert im.u32(0x61bb74) == 0xc09ccc58
    assert im.u32(0xc09ccc58) == 0x1d00
    assert im.u32(0xc09ccc58 + 0x414) == 0x186118
    assert im.u32(0xc09cd0a8) == 2  # image initializer, not live state
    spans = {f'0x{address:08x}': im.span(address, 4) for address in CHECKS}
    for address, expected in CHECKS.items():
        assert spans[f'0x{address:08x}']['bytes_hex'] == expected
    out = dict(scope='read-only byte assertions and table relationships; conditional reachability and physical key mapping remain unproven',
               trusted_manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
               tool_sha256=sha(Path(__file__).read_bytes()),
               registry_pointer=im.span(0x61bb74, 4),
               screen_id=im.span(0xc09ccc58, 4),
               screen_input_callback=im.span(0xc09ccc58 + 0x414, 4),
               mode_initializer=im.span(0xc09cd0a8, 4),
               instructions=spans)
    a.output.write_text(json.dumps(out, indent=2) + '\n')
    print('static accessibility byte assertions passed:', len(CHECKS) + 4)

if __name__ == '__main__':
    main()
