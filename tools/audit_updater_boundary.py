#!/usr/bin/env python3
"""Bounded static assertions for the updater-to-NAND-program boundary.

Reads canonical decoded sections and a previously recorded verifier result.
Does not execute firmware or communicate with a device.
"""
import json
from pathlib import Path
import zipfile
from trusted_image import Image, OPEN, sha


CHECKS = {
    0x10ff8c: ('bl', '#0x10f940'),
    0x110008: ('bl', '#0x10f838'),
    0x110054: ('bl', '#0x10f6a8'),
    0x10f8bc: ('bl', '#0x3122b4'),
    0x10f790: ('bne', '#0x10f758'),
    0x10f7a8: ('bl', '#0x110490'),
    0x235c24: ('bl', '#0x9c00'),
    0x235c3c: ('bl', '#0x18dbb0'),
    0x9c14: ('movne', 'r0, #0x20'),
    0x9c18: ('moveq', 'r0, #0x30'),
    0x9c30: ('bl', '#0x8b00'),
    0x8b78: ('bl', '#0x18e764'),
    0x8b88: ('mov', 'pc, r0'),
    0x9608: ('bl', '#0x8360'),
    0x859c: ('bl', '#0x82b8'),
    0x85b8: ('bl', '#0x80f4'),
    0x8618: ('bl', '#0x7098'),
    0x82f4: ('bl', '#0x6e60'),
    0x8334: ('bl', '#0x7098'),
    0x8aac: ('ldr', 'r1, [r0, #8]'),
    0x8ac0: ('bl', '#0x18dbb0'),
    0x714c: ('strh', 'r0, [r6, #0x10]'),
    0x717c: ('strh', 'r0, [r6, #0x1a]'),
    0x8184: ('strh', 'r0, [r5, #0x10]'),
    0x8814: ('strh', 'r0, [sl]'),
    0x10f6f8: ('bl', '#0x2ea6c'),
    0x10f708: ('bl', '#0x2ea84'),
    0x10f71c: ('bl', '#0x2ea90'),
    0x2eacc: ('bl', '#0x312278'),
    0x31228c: ('bl', '#0x313310'),
    0x313370: ('bl', '#0x233364'),
    0x23339c: ('bl', '#0x2351c8'),
    0x235210: ('bl', '#0x2359f8'),
    0x235a94: ('bl', '#0xbeec'),
    0xc0b4: ('bl', '#0xb6e0'),
    0xc0fc: ('bl', '#0xbcb8'),
    0xc188: ('bl', '#0xbcb8'),
    0xb7b0: ('strh', 'r0, [r5, #0x10]'),
    0xbe18: ('strh', 'r1, [r4, #0x10]'),
    0xc48c: ('strh', 'r0, [r7, #0x10]'),
}


def main():
    im = Image()
    rows = []
    for pc, expected in CHECKS.items():
        row = im.disasm(pc, pc + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(pc), row)
        rows.append(row)
    table = im.read(0xc09b5874, 16)
    assert table.hex() == '09000000690000000000000000b00000'
    nd1_selector = im.read(0xc09b58c8, 16)
    assert nd1_selector.hex() == '0a0000006900000000b0000001000000'
    route_index = im.read(0x840f3a + 0x69, 1)[0]
    assert route_index == 5
    mode_table = im.read(0x43f978, 38)
    assert im.read(0x43f992, 2).hex() == '2030'
    assert int.from_bytes(im.read(0x43f98c, 2), 'little') == 0xa7c
    assert 0x8b8c + 0xa7c == 0x9608
    old = OPEN/'evidence/directive-p1-replay/factory-926/result.json'
    prior = json.loads(old.read_text())
    assert prior['input_sha256'] == im.manifest['container_sha256']
    assert prior['returned'] and prior['r0'] == 0
    lengths = [prior['output_words'][2*i+3] for i in range(10)]
    assert lengths == [4096, 0, 0, 0, 4197888, 0, 0, 0, 0, 131072]
    archive = OPEN.parent/'research/YI-M1-firmware-3.2-int.zip'
    with zipfile.ZipFile(archive) as z:
        container = z.read('3.2-int/firmware.bin')
    assert sha(container) == im.manifest['container_sha256']
    nd1_first16 = container[0x707a00:0x707a10]
    assert nd1_first16.hex() == '313099992a000500ec08000000000000'
    result = {
        'scope': 'static ARM instruction checks plus audit of historical verifier output; no firmware execution',
        'trusted_manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'source_firmware_sha256': im.manifest['container_sha256'],
        'historical_verifier_result_sha256': sha(old.read_bytes()),
        'historical_verifier_output_lengths_by_route_index': lengths,
        'selector_9_table_entry_raw': table.hex(),
        'selector_10_table_entry_raw': nd1_selector.hex(),
        'selector_0x69_partition_index': route_index,
        'nand_mode_table_raw': mode_table.hex(),
        'ptbl_mode_0x30_dispatch_target': '0x00009608',
        'factory_nd1_body_file_offset': '0x00707a00',
        'factory_nd1_first16_hex': nd1_first16.hex(),
        'asserted_instructions': rows,
        'limitations': [
            'Historical verifier output is from a selected emulator ABI frame, not camera memory.',
            'Branch reachability and NAND register state are not established by single-instruction assertions.',
            'Exact first physical program instruction is conditional inside the low-level routine.'
        ],
    }
    path = OPEN/'evidence/p1-wrapper-boundary-audit.json'
    path.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'status': 'pass', 'assertions': len(rows), 'active_routes': [i for i,n in enumerate(lengths) if n]}))


if __name__ == '__main__':
    main()
