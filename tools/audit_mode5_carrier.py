#!/usr/bin/env python3
"""Read-only argument trace from preference RAM shadow to conditional NAND write."""
import json
import struct
from pathlib import Path

from trusted_image import Image


def main():
    im = Image()
    ranges = {
        'flush_on_changed_struct': (0x000f4b6c, 0x000f4bac),
        'copy_struct_to_shadow': (0x000f4830, 0x000f4868),
        'invoke_storage': (0x000f48c8, 0x000f48ec),
        'map_selector_to_record': (0x000f471c, 0x000f4784),
        'map_copy_helper': (0x000f5768, 0x000f577c),
        'map_early_return': (0x002fe4d8, 0x002fe4e4),
        'write_wrapper': (0x000f4788, 0x000f47ec),
        'wrapper_stack_setup': (0x000f571c, 0x000f5728),
        'wrapper_zero_buffer': (0x0035038c, 0x00350398),
        'zero_primitive': (0x0018df70, 0x0018df8c),
        'wrapper_map_arguments': (0x003ce550, 0x003ce55c),
        'wrapper_result_argument': (0x00112470, 0x00112478),
        'argument_helpers': (0x0006f750, 0x0006f75c),
        'storage_entry': (0x00312278, 0x00312294),
        'storage_dispatch': (0x00313310, 0x00313378),
        'driver_bridge': (0x00233364, 0x002333b4),
        'partition_and_write': (0x002351c8, 0x00235228),
        'partition_map': (0x00235080, 0x002350d4),
        'nand_write_gate': (0x002359f8, 0x00235aa8),
        'partition_zero_driver': (0x0000c234, 0x0000c29c),
        'partition_zero_program_mmio': (0x0000c480, 0x0000c4a8),
        'fallback_driver': (0x0000beec, 0x0000bf34),
    }
    data = {
        'method': 'trusted-image byte spans and A32 disassembly; static conditional path only',
        'manifest_sha256_sections': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'disassembly': {k: im.disasm(a, b) for k, (a, b) in ranges.items()},
        'partition_map_known_controls': {
            'selector_0x68': im.span(0x00840f3a + 0x68, 1),
            'selector_0x69': im.span(0x00840f3a + 0x69, 1),
        },
        'selector_record_table': [
            {**im.span(0xc09b5874 + 16*i, 16),
             'words': [f'0x{x:08x}' for x in struct.unpack('<4I', im.read(0xc09b5874 + 16*i, 16))]}
            for i in range(5)
        ],
    }
    assert data['selector_record_table'][1]['words'] == [
        '0x00000000', '0x00000068', '0x00000000', '0x00000040']
    assert data['partition_map_known_controls']['selector_0x68']['bytes_hex'] == '00'
    assert data['partition_map_known_controls']['selector_0x69']['bytes_hex'] == '05'
    def instruction(addr):
        return im.disasm(addr, addr+4)[0]
    for addr, mnemonic in [(0x000f47d4, 'bl'), (0x0031228c, 'bl'),
                           (0x00313370, 'bl'), (0x0023339c, 'bl'),
                           (0x002351e4, 'bl'), (0x00235210, 'bl'),
                           (0x00235a7c, 'bl'), (0x00235a94, 'bl'),
                           (0x0000c48c, 'strh')]:
        assert instruction(addr)['mnemonic'] == mnemonic
    path = Path(__file__).resolve().parents[1] / 'evidence' / 'mode5-carrier-169-v3.json'
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(path),
                      'record_for_code_0': data['selector_record_table'][1],
                      'partition_index_for_0x68': 0,
                      'positive_control_0x69_partition_index': 5}))


if __name__ == '__main__':
    main()
