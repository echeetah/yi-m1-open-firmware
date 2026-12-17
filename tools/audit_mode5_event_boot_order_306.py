#!/usr/bin/env python3
"""Read-only audit of preference shadow copy versus USB worker/IRQ registration order."""

import json
from pathlib import Path
import sys

from trusted_image import Image, sha


ANCHORS = {
    0xdbac: ('push', '{r0, r1, r2, lr}', None),
    0xdbb0: ('bl', '#0xf670', None),
    0xdbb4: ('bl', '#0x191b78', None),
    0xdbb8: ('bl', '#0xf5508', None),
    0xdbbc: ('bl', '#0x2f581c', None),
    0xdbc4: ('bl', '#0xe368', None),
    0xdbd0: ('beq', '#0xdbd8', None),
    0xdbd4: ('b', '#0xdbd4', None),
    0xdc5c: ('bl', '#0xdd54', None),
    0xdd54: ('str', 'lr, [sp, #-4]!', None),
    0xdd78: ('bl', '#0xdeb4', None),
    0xdeb4: ('push', '{r4, r5, lr}', None),
    0xdec0: ('bl', '#0x2f5c34', None),
    0xdec8: ('bl', '#0x322438', None),
    0x322438: ('b', '#0x2fd950', None),
    0x2f5c34: ('push', '{r4, r5, lr}', None),
    0x2f5c9c: ('ldr', 'r2, [pc, #0x9ec]', '0x002f6a48'),
    0x2f5cc4: ('bl', '#0x2eac', None),
    0x2fd950: ('push', '{r4, r5, lr}', None),
    0x2fd9d4: ('bl', '#0x2fdd1c', None),
    0x2fda10: ('ldr', 'r1, [pc, #0x2e4]', '0xc140e780'),
    0x2fda14: ('str', 'r0, [r1]', None),
    0x2fda34: ('ldr', 'ip, [pc, #0x2c8]', '0x002fdb6c'),
    0x2fda3c: ('stm', 'sp, {r5, ip}', None),
    0x2fda44: ('mov', 'r0, #0x52', None),
    0x2fda48: ('bl', '#0x51c8', None),
    0xf5508: ('str', 'lr, [sp, #-4]!', None),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    rows = {}
    for pc, (mnemonic, operands, literal) in ANCHORS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
        if literal is not None:
            assert row['literal']['u32'] == literal, (hex(pc), row)
        rows[hex(pc)] = row
    assert im.u32(0xf56d4) == 0x5ffe0000
    caller_rows = im.branch_candidates([0x2f5c34, 0x2fd950, 0xf5508])
    callers = {hex(t): [r['vma'] for r in caller_rows[f'0x{t:08x}']]
               for t in (0x2f5c34, 0x2fd950, 0xf5508)}
    assert callers['0x2f5c34'] == ['0x0000dec0']
    assert callers['0x2fd950'] == ['0x00322438']
    assert callers['0xf5508'] == ['0x0000dbb8']
    result = {
        'scope': 'normal direct A32 application initialization path through shadow copy and USB worker/IRQ registration attempts',
        'trusted_manifest_sha256': sha((im.directory / 'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'direct_a32_callers': callers,
        'conditional_order': [
            'dbac main initializer calls f5508 at dbb8; f5508 uses 0x5ffe0000 as shadow source as established in prior audits.',
            'On normal continuation through intervening checks, dc5c calls dd54; dd78 calls deb4.',
            'deb4 calls 2f5c34 at dec0, then 322438 at dec8; the latter branches to 2fd950.',
            '2f5c34 passes worker pointer 2f6a48 to 2eac; 2fd950 passes IRQ callback 2fdb6c and ID 0x52 to 51c8.',
            'Thus these explicit registration attempts follow the shadow copy on this one initialization path.',
        ],
        'limits': [
            'The path depends on normal returns and passing intervening startup gates; registration success is not observed.',
            'This does not exclude earlier/other worker or IRQ setup through indirect calls, different boot stages or BootROM.',
            'The shadow copy is not the later b0ae8 restore into c1401178, and no 0x74 request or 0x14 reply is proven.',
            'No firmware execution or camera access was performed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
