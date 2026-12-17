#!/usr/bin/env python3
"""Read-only enumeration of 12 saved BLE characteristic UUID records."""
import json
import sys
import uuid
from pathlib import Path

from trusted_image import Image, sha


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    a = im.disasm(0x163c40, 0x163c5c)
    b = im.disasm(0x163d78, 0x163d84)
    assert a[0]['mnemonic'] == 'mov' and a[0]['operands'] == 'r2, #0xc'
    assert a[2]['literal']['u32'] == '0xc09c3828'
    assert b[0]['literal']['u32'] == '0xc09c3828'
    rows = []
    for i in range(12):
        addr = 0xc09c3828 + 28 * i
        raw = im.read(addr, 16)
        rows.append({'index': i, 'record': im.span(addr, 28),
                     'uuid': str(uuid.UUID(bytes=raw[::-1])),
                     'word16': f'0x{im.u32(addr+16):08x}',
                     'word20': f'0x{im.u32(addr+20):08x}',
                     'word24': f'0x{im.u32(addr+24):08x}'})
    assert rows[0]['uuid'] == '41106da0-25ad-477b-a884-5038b6de4649'
    assert rows[6]['uuid'] == '41106da7-25ad-477b-a884-5038b6de4649'
    assert rows[3]['uuid'] == '41106da4-25ad-477b-a884-5038b6de4649'
    result = {'scope': 'Saved 12-entry UUID table and its direct 0x163c48/0x163d78 references; no GATT write-to-event mapping',
              'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
              'tool_sha256': sha(Path(__file__).read_bytes()),
              'setup_window': a, 'lookup_window': b, 'rows': rows}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'{len(rows)} saved characteristic records checked')


if __name__ == '__main__':
    main()
