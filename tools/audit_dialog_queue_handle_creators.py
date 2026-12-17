#!/usr/bin/env python3
"""Read-only audit of six queue-handle creation stores in the saved A32 image."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


BASE = 0xc09d9854
ROWS = (
    (0xc09d9a38, 0x12c, 0x247218, 0x24721c, 0x1e4),
    (0xc09d9a58, 0x14c, 0x2473b8, 0x2473bc, 0x204),
    (0xc09d9a5c, 0x150, 0x2473ec, 0x2473f0, 0x208),
    (0xc09d9a84, 0x178, 0x2475f4, 0x2475f8, 0x230),
    (0xc09d9a88, 0x17c, 0x247628, 0x24762c, 0x234),
    (0xc09d9a8c, 0x180, 0x24765c, 0x247660, 0x238),
)


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    init = im.disasm(0x245d14, 0x245d54)
    assert init[1]['operands'] == 'sp, sp, #0x90'
    assert init[2]['operands'] == 'r6, r0'
    assert init[7]['literal']['u32'] == f'0x{BASE:08x}'
    assert init[7]['operands'].startswith('r5, [pc,')
    assert im.u32(0xc09d9a38) == 0xffffffff
    branches = im.branch_candidates([0x195e74, 0x245d14])
    creator_sites = [int(r['vma'], 16) for r in branches['0x00195e74']]
    init_sites = [int(r['vma'], 16) for r in branches['0x00245d14']]
    assert len(creator_sites) == 26 and init_sites == [0x327484]
    result_rows = []
    for handle, config_offset, call, store, store_offset in ROWS:
        assert BASE + store_offset == handle
        assert call in creator_sites
        assert im.u32(handle) == 0xffffffff
        window = im.disasm(call - 0x24, store + 0x10)
        by_pc = {int(r['vma'], 16): r for r in window}
        assert by_pc[call]['mnemonic'] == 'bl'
        assert by_pc[call]['operands'] == '#0x195e74'
        assert by_pc[store]['mnemonic'] == 'str'
        assert by_pc[store]['operands'] == f'r0, [r5, #0x{store_offset:x}]'
        assert any(r['mnemonic'] == 'ldr' and
                   r['operands'] == f'r0, [r6, #0x{config_offset:x}]'
                   for r in window)
        assert any(r['mnemonic'] == 'cmp' and r['operands'] == 'r0, #0'
                   for r in window)
        assert any(r['mnemonic'] == 'beq' for r in window)
        result_rows.append(dict(handle_initial=im.span(handle, 4),
                                config_offset=f'0x{config_offset:x}',
                                creator_call=f'0x{call:08x}',
                                result_store=f'0x{store:08x}',
                                base_offset=f'0x{store_offset:x}',
                                window=window))
    result = dict(scope='Six direct queue creator result stores inside 0x245d14, with saved A32 bytes; conditional config and runtime success remain unproved.',
                  manifest_sha256=sha((im.directory/'MANIFEST.json').read_bytes()),
                  tool_sha256=sha(Path(__file__).read_bytes()),
                  base_initializer=init,
                  upstream_caller=im.disasm(0x327468, 0x32748c),
                  preceding_batch_gate=im.disasm(0x2471d4, 0x2471f4),
                  creator_allocate_return=im.disasm(0x195e74, 0x195e9c)
                      + im.disasm(0x195eec, 0x195f70)
                      + im.disasm(0x195fd0, 0x195fdc),
                  creator_direct_call_sites=branches['0x00195e74'],
                  initializer_direct_call_sites=branches['0x00245d14'],
                  handle_rows=result_rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('six queue-handle creator return stores verified; one direct initializer caller')


if __name__ == '__main__':
    main()
