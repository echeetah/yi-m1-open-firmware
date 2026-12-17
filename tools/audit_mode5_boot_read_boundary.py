#!/usr/bin/env python3
"""Bound the visible boot readback claim without executing camera firmware."""

import json
import sys
from pathlib import Path

from trusted_image import Image, sha


ANCHORS = {
    0x2914: ('ldr', 'r2, [pc, #4]'),
    0x2918: ('str', 'r1, [r2, r0, lsl #2]'),
    0x291c: ('bx', 'lr'),
    0x2438: ('mov', 'r3, #0x3f'),
    0x243c: ('mcr', 'p15, #0, r3, c6, c0, #0'),
    0x2448: ('mov', 'r3, #0x4000003b'),
    0x244c: ('mcr', 'p15, #0, r3, c6, c2, #0'),
    0x24ac: ('mcr', 'p15, #0, r3, c1, c0, #0'),
    0xdbb0: ('bl', '#0xf670'),
    0xdbb4: ('bl', '#0x191b78'),
    0xdbb8: ('bl', '#0xf5508'),
    0xf670: ('str', 'lr, [sp, #-4]!'),
    0xf67c: ('bl', '#0x2914'),
    0xf688: ('bl', '#0x2914'),
    0xf694: ('bl', '#0x2914'),
    0xf6a0: ('bl', '#0x2914'),
    0xf550c: ('ldr', 'r0, [pc, #0x1ac]'),
    0xf5510: ('ldr', 'r1, [pc, #0x1bc]'),
    0xf5514: ('str', 'r1, [r0]'),
    0xf5544: ('mov', 'r2, #0x4a0'),
    0xf5548: ('bl', '#0x18cbb4'),
}


def main():
    out = Path(sys.argv[1])
    if out.exists():
        raise SystemExit('refusing to overwrite evidence')
    im = Image()
    rows = {}
    for address, expected in ANCHORS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row['mnemonic'], row['operands']) == expected, (hex(address), row)
        rows[f'0x{address:08x}'] = row
    assert rows['0x000f550c']['literal']['u32'] == '0xc1403d88'
    assert rows['0x000f5510']['literal']['u32'] == '0x5ffe0000'
    assert rows['0x00002914']['literal']['u32'] == '0xc14de414'

    ipl = json.loads((out.parent/'mode5-shadow-ipl-transfer-198.json').read_text())
    callback = json.loads((out.parent/'mode5-ipl-callback-destination-206-v2.json').read_text())
    handoff = json.loads((out.parent/'mode5-ipl-shadow-handoff-226-v2.json').read_text())
    assert len(ipl['verified_records']) == 55
    assert len(ipl['transfers']) == 10
    assert ipl['shadow_range'] == ['0x5ffe0000', '0x5ffe04a0']
    assert callback['scratch_pointer_literal']['value'] == '0x2300f700'
    assert handoff['sections']['IPL']['aligned_words_0x5ff00000_to_0x5fffffff'] == []
    assert handoff['sections']['ND1']['aligned_words_0x5ff00000_to_0x5fffffff'] == []

    source = 0x5ffe0000
    preference = source + 0x1cc
    region_start = 0x40000000
    region_end = 0x80000000
    assert region_start <= source < preference < region_end
    evidence = {
        'scope': 'bounded boot readback evidence and MPU-region observation; no global proof that shadow is never loaded',
        'manifest_sha256': sha((im.directory/'MANIFEST.json').read_bytes()),
        'auditor_sha256': sha(Path(__file__).read_bytes()),
        'anchors': rows,
        'pre_copy_registration_body': im.disasm(0xf670, 0xf6ac),
        'registration_target_body': im.disasm(0x2914, 0x2920),
        'shadow_pointer_setup_and_copy': im.disasm(0xf5508, 0xf554c),
        'prior_evidence': {
            name: sha((out.parent/name).read_bytes()) for name in (
                'mode5-shadow-ipl-transfer-198.json',
                'mode5-ipl-callback-destination-206-v2.json',
                'mode5-ipl-shadow-handoff-226-v2.json',
                'mode5-carrier-first-program-255-v3.json',
            )
        },
        'checked_prior_facts': {
            'ipl_section_records': 55,
            'known_ipl_section_transfers': 10,
            'known_ipl_boot_status_one_read_destination': '0x2300f700',
            'aligned_near_shadow_words_in_ipl_and_nd1': 0,
        },
        'address_observation': {
            'region2_encoded': '0x4000003b',
            'region2_start_if_mpu_format': f'0x{region_start:08x}',
            'region2_end_exclusive_if_mpu_format': f'0x{region_end:08x}',
            'shadow': f'0x{source:08x}',
            'preference': f'0x{preference:08x}',
        },
        'limitations': [
            'MPU-region setup establishes no NAND-versus-RAM bus identity or persistence.',
            'Known IPL transfer/callback cuts do not cover indirect calls, computed destinations, DMA, other IPL paths, or BootROM.',
            'The four direct calls in f670 register functions; their downstream execution and nested effects are not classified here.',
            'No camera RAM, NAND image, power-cycle readback, event, guard, or backend mode 5 was observed.',
        ],
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n')


if __name__ == '__main__':
    main()
