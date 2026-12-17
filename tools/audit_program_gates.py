#!/usr/bin/env python3
"""Bounded byte assertions for updater NAND boundaries; never executes firmware."""

import json
from pathlib import Path

from trusted_image import Image, OPEN, sha


# Encoded ARM instruction bytes copied from short, address-calibrated windows.
# A disagreement fails closed rather than producing a narrative from other code.
CHECKS = {
    0x10f790: 'f0ffff1a', 0x10f794: '080d02eb', 0x10f798: 'd0ffff1a',
    0x10f7a8: '380300eb', 0x235c14: '0530a0e1', 0x235c24: 'f54ff7eb',
    0x9c18: '3000a003', 0x9c30: 'b2fbffeb', 0x9c60: 'd0ffffeb',
    0x9bc8: 'e4f9ffeb', 0x8b78: 'f91606eb', 0x8b88: '00f0a0e1',
    0x9318: '010050e2', 0x9328: '04008715', 0x9608: '54fbffeb',
    0x8388: '400011e3', 0x838c: '10001113', 0x839c: '00005013',
    0x83d4: '010070e3', 0x83e8: 'b80094e5', 0x83f8: '1600001a',
    0x8424: '200852e1', 0x8454: '9301000a', 0x84b8: '68faffeb',
    0x8558: '000051e1', 0x8564: '010071e3', 0x8568: '0e00000a',
    0x85b8: 'cdfeffeb', 0x8618: '9efaffeb', 0x862c: 'aa10d4e5',
    0x8634: '1700001a', 0x86a4: '0f0050e3', 0x86a8: '5600000a',
    0x8aac: '081090e5', 0x8ac0: '3a1406eb', 0x8afc: 'f18fbde8',
    0x8184: 'b001c5e1', 0x7144: '8000a0e3', 0x714c: 'b001c6e1',
    0x717c: 'ba01c6e1', 0x8814: 'b000cae1', 0x8848: 'b000cae1',
    0x235a94: '1459f7eb', 0xb7b0: 'b001c5e1', 0xbe18: 'b011c4e1',
}


def main():
    image = Image()
    rows = []
    for pc, expected in CHECKS.items():
        row = image.disasm(pc, pc + 4)[0]
        assert row['bytes_hex'] == expected, (hex(pc), row['bytes_hex'], expected)
        rows.append(row)
    table = image.read(0x43f978, 38)
    assert table.hex() == 'a407c00fc80fd00f9c0e180d9c0b840aac07c0077c0a0000dc0f2030ecf0f1f2f3f4f9fcfeff'
    assert table[0x1a:0x1c] == b'\x20\x30'
    assert int.from_bytes(image.read(0x43f98c, 2), 'little') == 0xa7c
    prior_file = OPEN/'evidence/directive-p1-replay/factory-926/result.json'
    prior = json.loads(prior_file.read_text())
    assert prior['input_sha256'] == image.manifest['container_sha256']
    lengths = [prior['output_words'][2*i+3] for i in range(10)]
    assert lengths == [4096, 0, 0, 0, 4197888, 0, 0, 0, 0, 131072]
    dependencies = [
        OPEN/'evidence/p1-wrapper-ptbl-write/disassembly.txt',
        OPEN/'evidence/p1-wrapper-8360/disassembly.txt',
        OPEN/'evidence/p1-wrapper-8360-full/disassembly.txt',
        OPEN/'evidence/p1-wrapper-ptbl-preprogram/disassembly.txt',
        OPEN/'evidence/p1-wrapper-ptbl-dispatch/disassembly.txt',
        OPEN/'evidence/p1-wrapper-physical/disassembly.txt',
        OPEN/'evidence/p1-wrapper-preloop/disassembly.txt',
    ]
    out = {
        'method': 'static byte assertions against canonical decoded ARM sections; no firmware execution, simulation, or device I/O',
        'trusted_manifest_sha256': sha((image.directory/'MANIFEST.json').read_bytes()),
        'container_sha256': image.manifest['container_sha256'],
        'tool_sha256': sha(Path(__file__).read_bytes()),
        'historical_verifier_result_sha256': sha(prior_file.read_bytes()),
        'historical_route_lengths': lengths,
        'mode_table': image.span(0x43f978, 38),
        'mode_0x30_offset_u16': '0x0a7c',
        'mode_0x30_dispatch_pc': '0x00009608',
        'asserted_arm_instructions': rows,
        'source_window_sha256': {str(p.relative_to(OPEN)): sha(p.read_bytes()) for p in dependencies},
        'limits_of_inference': [
            'A byte assertion proves the local instruction encoding, not path reachability.',
            'Resident PTBL, bad-block map, controller flags, and semaphores are runtime inputs unavailable offline.',
            'The first NAND command depends on branches; no camera-observed event is asserted.',
        ],
    }
    target = OPEN/'evidence/p1-program-gates/manifest.json'
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise FileExistsError(target)
    target.write_text(json.dumps(out, indent=2)+'\n')
    print(json.dumps({'status': 'pass', 'assertions': len(rows), 'evidence': str(target)}))


if __name__ == '__main__':
    main()
