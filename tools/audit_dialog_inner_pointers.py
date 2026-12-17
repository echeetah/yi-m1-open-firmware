#!/usr/bin/env python3
"""Read-only aligned pointer scan around named GUI and raw-input entry windows."""
import json
import struct
import sys
from pathlib import Path

from trusted_image import BASES, Image, sha


WINDOWS = {
    'raw_0x32364c_window': (0x32364c, 0x323a4c),
    'raw_0x3224d0_window': (0x3224d0, 0x3226d0),
    'packet_0x253b4_window': (0x253b4, 0x255b4),
    'gui_0x14e3ac_window': (0x14e3ac, 0x14e4ac),
    'gui_0x1499bc_window': (0x1499bc, 0x149dbc),
    'dialog_0x186118_window': (0x186118, 0x186318),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to replace evidence')
    im = Image()
    hits = {k: [] for k in WINDOWS}
    for section in ('rodata', 'data'):
        blob = im.blobs[section]
        for off in range(0, len(blob)-3, 4):
            value = struct.unpack_from('<I', blob, off)[0]
            if value & 3:
                continue
            for name, (lo, hi) in WINDOWS.items():
                if lo <= value < hi:
                    hits[name].append({'pointer': im.span(BASES[section]+off, 4),
                                       'value': f'0x{value:08x}'})
    assert [(h['pointer']['vma'], h['value']) for h in hits['gui_0x1499bc_window']] == [
        ('0xc09bbfd0', '0x001499bc'), ('0xc09bbfd4', '0x00149c34')]
    assert [(h['pointer']['vma'], h['value']) for h in hits['dialog_0x186118_window']] == [
        ('0xc09cd06c', '0x00186118')]
    assert im.disasm(0x149c34, 0x149c38)[0]['mnemonic'] == 'push'
    assert im.disasm(0x149c48, 0x149c4c)[0]['operands'] == 'r2, [r0, #0x418]'
    assert im.disasm(0x149c54, 0x149c58)[0]['operands'] == 'r2'
    assert im.disasm(0x149c3c, 0x149c40)[0]['literal']['u32'] == '0x0061bb10'
    assert im.disasm(0xff260, 0xff264)[0]['operands'] == 'r5, #0'
    assert im.disasm(0x149c5c, 0x149c60)[0]['operands'] == 'r5, #0x40'
    assert im.disasm(0x149c60, 0x149c64)[0]['operands'] == '#0x149c3c'
    descriptor_table = [im.u32(0x61bb10 + 4*i) for i in range(64)]
    assert descriptor_table[25] == 0xc09ccc58
    assert descriptor_table[26] == 0xc09cd0b4
    assert im.u32(descriptor_table[25]) == 0x1d00
    assert im.u32(descriptor_table[25]+0x414) == 0x186118
    assert im.u32(descriptor_table[25]+0x418) == 0x185bb0
    assert im.u32(descriptor_table[26]) == 0x1d01
    assert im.u32(descriptor_table[26]+0x414) == 0x18668c
    assert im.u32(descriptor_table[26]+0x418) == 0x186448
    assert im.disasm(0x185bb0, 0x185bb4)[0]['operands'] == 'r2, #0x1d00'
    assert im.disasm(0x185bb4, 0x185bb8)[0]['operands'] == '#0x147db4'
    assert im.disasm(0x147db4, 0x147db8)[0]['operands'] == 'r2, [r0]'
    assert im.disasm(0x147dbc, 0x147dc0)[0]['operands'] == 'r1, [r0, #4]'
    assert im.disasm(0x1497ec,0x1497f0)[0]['literal']['u32'] == '0xc09bbf58'
    assert im.disasm(0x186340,0x186344)[0]['operands'] == 'r0, r5'
    assert im.disasm(0x186344,0x186348)[0]['operands'] == 'r1, #0x1d00'
    assert im.disasm(0x186348,0x18634c)[0]['operands'] == '#0x1492fc'
    assert im.disasm(0x149304,0x149308)[0]['operands'] == 'r6, r0'
    assert im.disasm(0xf6c54,0xf6c58)[0]['operands'] == 'r5, r1'
    assert im.disasm(0x149364,0x149368)[0]['literal']['u32'] == '0x0061bb10'
    assert im.disasm(0x14937c,0x149380)[0]['operands'] == 'r7, r1'
    assert im.disasm(0x149424,0x149428)[0]['operands'] == 'r0, [r7]'
    assert im.disasm(0x149428,0x14942c)[0]['operands'] == 'r7, [r6, #0x184]'
    assert im.disasm(0x1499c8,0x1499cc)[0]['operands'] == 'r4, [r6, #0x184]'
    assert im.disasm(0x149c20,0x149c24)[0]['operands'] == 'r0, [r6, #0x184]'
    assert im.disasm(0x14de34,0x14de38)[0]['literal']['u32'] == '0xc09bbf58'
    assert im.disasm(0x14de3c,0x14de40)[0]['operands'] == 'r2, [r0, #0x78]'
    assert im.disasm(0x14de44,0x14de48)[0]['operands'] == 'r2'
    assert im.disasm(0x14de70,0x14de74)[0]['literal']['u32'] == '0xc09bbf58'
    assert im.disasm(0x14de74,0x14de78)[0]['operands'] == 'r1, [r0, #0x7c]'
    assert im.disasm(0x14de78,0x14de7c)[0]['operands'] == 'r1'
    assert 0xc09bbf58 + 0x184 == 0xc09bc0dc
    assert im.u32(0xc09bc0dc) == 0
    result = {'scope': 'All aligned u32 values in trusted rodata and data within six bounded entry windows; hits are pointer candidates, not runtime registrations or exact function boundaries',
              'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
              'tool_sha256': sha(Path(__file__).read_bytes()),
              'windows': {k: {'start': f'0x{lo:08x}', 'end_exclusive': f'0x{hi:08x}',
                              'hits': hits[k]} for k, (lo, hi) in WINDOWS.items()},
              'gui_149c34_disassembly': im.disasm(0xff25c,0xff268) + im.disasm(0x149c34, 0x149c68),
              'descriptor_table': [im.span(0x61bb10+4*i,4) | {'index':i,'value':f'0x{p:08x}'} for i,p in enumerate(descriptor_table)],
              'dialog_descriptor': {'index':25,'base':im.span(descriptor_table[25],4),
                                    'callback_414':im.span(descriptor_table[25]+0x414,4),
                                    'initializer_418':im.span(descriptor_table[25]+0x418,4)},
              'neighbor_descriptor': {'index':26,'base':im.span(descriptor_table[26],4),
                                      'callback_414':im.span(descriptor_table[26]+0x414,4),
                                      'initializer_418':im.span(descriptor_table[26]+0x418,4)},
              'initializer_disassembly': im.disasm(0x185bb0,0x185bb8) + im.disasm(0x147db4,0x147dc4),
              'screen_switch_disassembly': im.disasm(0x1497ec,0x1497f4) + im.disasm(0x1862fc,0x186354) + im.disasm(0x1492fc,0x1493a0) + im.disasm(0x1493e0,0x149430) + im.disasm(0x1499bc,0x1499d0) + im.disasm(0x149c20,0x149c30),
              'context_callback_call_sites': im.disasm(0x14de28,0x14de4c) + im.disasm(0x14de70,0x14de7c),
              'gui_pair_data': im.span(0xc09bbfd0, 8),
              'current_descriptor_saved_slot': im.span(0xc09bc0dc,4),
              'dialog_callback_data': im.span(0xc09cd06c, 4)}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(f'checked six windows; {sum(len(v) for v in hits.values())} pointer-window hits')


if __name__ == '__main__':
    main()
