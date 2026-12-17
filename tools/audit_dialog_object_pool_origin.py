#!/usr/bin/env python3
"""Read-only trace of the direct bootstrap's object-pool backing allocation."""
import json
from pathlib import Path
import sys

from trusted_image import Image, sha


def check(im, pc, mnemonic, operands):
    row = im.disasm(pc, pc + 4)[0]
    assert (row['mnemonic'], row['operands']) == (mnemonic, operands), (hex(pc), row)
    return row


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    anchors = [
        (0x2070, 'ldr', 'r0, [pc, #0xdc]'),
        (0x2078, 'str', 'r0, [r1]'),
        (0x207c, 'ldr', 'r0, [pc, #0xd8]'),
        (0x2084, 'str', 'r0, [r1]'),
        (0x327354, 'sub', 'sp, sp, #0x218'),
        (0x327360, 'bl', '#0x18df70'),
        (0x327458, 'ldr', 'r1, [pc, #0x318]'),
        (0x32745c, 'add', 'r0, sp, #0x1e4'),
        (0x327460, 'mov', 'r2, #0x34'),
        (0x327464, 'bl', '#0x18dbb0'),
        (0x327484, 'bl', '#0x245d14'),
        (0x245d1c, 'mov', 'r6, r0'),
        (0x245d30, 'ldr', 'r5, [pc, #0xf9c]'),
        (0x245d34, 'mov', 'r7, #0'),
        (0x245d40, 'mov', 'sl, #1'),
        (0x2476a4, 'cmp', 'r4, #0'),
        (0x2476a8, 'bne', '#0x247918'),
        (0x2476ac, 'ldr', 'r0, [r6, #0x1e4]'),
        (0x2476b8, 'beq', '#0x2476e8'),
        (0x2476c4, 'stm', 'r0, {r7, sl, ip}'),
        (0x2476c8, 'ldr', 'r0, [r6, #0x1f0]'),
        (0x2476cc, 'str', 'r0, [sp, #0x24]'),
        (0x2476d4, 'bl', '#0x19832c'),
        (0x2476d8, 'str', 'r0, [r5, #0x240]'),
        (0x1983c0, 'ldmib', 'r5, {r2, r3, r4}'),
        (0x1983cc, 'bic', 'r7, r1, #3'),
        (0x1983d0, 'mul', 'sl, r7, r3'),
        (0x1983d4, 'tst', 'r2, #0x20'),
        (0x1983f0, 'mov', 'r0, sl'),
        (0x1983f4, 'bl', '#0x4478'),
        (0x1983f8, 'movs', 'r6, r0'),
        (0x198494, 'mov', 'sl, r6'),
        (0x19849c, 'stmib', 'fp, {r0, r2, r3, r5, r6, sl, ip}'),
        (0x198680, 'ldr', 'r0, [r4, #0x20]'),
        (0x19868c, 'ldr', 'r1, [r4, #0x2c]'),
        (0x198694, 'ldreq', 'r0, [r4, #0x28]'),
        (0x198698, 'streq', 'r0, [r5]'),
        (0x2d9228, 'ldr', 'r2, [pc, #0x4f0]'),
        (0x2d9238, 'bl', '#0x1985c8'),
    ]
    checked = [check(im, *a) for a in anchors]
    assert im.disasm(0x327458, 0x32745c)[0]['literal']['u32'] == '0x0085e6d8'
    assert im.disasm(0x245d30, 0x245d34)[0]['literal']['u32'] == '0xc09d9854'
    assert im.disasm(0x2d9228, 0x2d922c)[0]['literal']['u32'] == '0xc09d9a94'
    assert im.u32(0xc09d9a94) == 0xffffffff
    assert im.u32(0x85e6d8) == 0xc000
    assert im.u32(0x85e6e4) == 0
    assert im.disasm(0x2070, 0x2074)[0]['literal']['u32'] == '0xc16d7ba0'
    assert im.disasm(0x207c, 0x2080)[0]['literal']['u32'] == '0xc18120a0'
    assert 0xc09ccc58 < 0xc16d7ba0 < 0xc18120a0
    assert 0xc09c9e18 < 0xc16d7ba0
    assert 0xc000 < 0xc18120a0 - 0xc16d7ba0
    direct_bootstrap_calls = im.branch_candidates([0x245d14])
    assert [row['vma'] for row in direct_bootstrap_calls['0x00245d14']] == [
        '0x00327484']

    result = dict(
        scope='Single direct bootstrap 0x327484 -> 0x245d14, ordinary pool creation and first available 0x1985c8 result. Conditional on successful bootstrap/allocator, unmodified pool, and no other setter/alias writer; not a whole-runtime nonalias theorem.',
        manifest_sha256=sha((im.directory / 'MANIFEST.json').read_bytes()),
        tool_sha256=sha(Path(__file__).read_bytes()),
        anchors=checked,
        direct_bootstrap_calls=direct_bootstrap_calls,
        config_source=im.span(0x85e6d8, 0x34),
        pool_handle_initial=im.span(0xc09d9a94, 4),
        config=dict(flags=0, item_count=1, item_size=0xc000,
                    external_buffer_pointer=0,
                    requested_heap_bytes=0xc000),
        ordinary_heap_bounds=dict(start='0xc16d7ba0', end_exclusive='0xc18120a0',
                                  gui_descriptor='0xc09ccc58',
                                  possible_second_index_base='0xc09c9e18'),
        windows={
            'startup_heap_bounds': im.disasm(0x2070, 0x2088),
            'bootstrap_config_copy': im.disasm(0x32744c, 0x327488),
            'pool_creator_call': im.disasm(0x2476a4, 0x2476e8),
            'pool_create_alloc': im.disasm(0x1983c0, 0x198408),
            'pool_create_state': im.disasm(0x198450, 0x1984b4),
            'pool_get_first_available': im.disasm(0x198658, 0x1986d0),
            'getter_pool_request': im.disasm(0x2d9228, 0x2d9264),
        },
        limitations=[
            'The bootstrap may skip the pool creator on preceding errors; creator and heap allocation can fail.',
            'Other bootstraps, indirect calls, later pool mutation or 0xfe27c setter override are not excluded.',
            'Heap bounds derive from startup/list initialization; a corrupted or replaced free list can violate them.',
            'The 0x1985c8 return is conditional on a valid pool handle and an available block.',
        ],
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print('direct bootstrap creates one 0xc000-byte ordinary-heap-backed object pool conditionally')


if __name__ == '__main__':
    main()
