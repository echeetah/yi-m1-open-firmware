#!/usr/bin/env python3
"""Read-only, SHA-checked A32 audit of ASDK00/0x012e USB identity."""

import json
import hashlib
from pathlib import Path

from trusted_image import Image, BASES


def occurrences(blob, needle):
    hits = []
    pos = -1
    while True:
        pos = blob.find(needle, pos + 1)
        if pos < 0:
            return hits
        hits.append(pos)


def main():
    im = Image()
    windows = {
        'selector_read_write': im.disasm(0xB3F04, 0xB3F0C) + im.disasm(0x18B70, 0x18B80),
        'pid_dispatch': im.disasm(0xB4D1C, 0xB4D4C),
        'model_dispatch': im.disasm(0xB467C, 0xB46C0),
        'identity_builder': im.disasm(0x1098F8, 0x1099C0),
        'usb_config_entry': im.disasm(0x2FE424, 0x2FE42C) + im.disasm(0xE144, 0xE150),
        'usb_config_copy': im.disasm(0x2FEBA0, 0x2FEC10),
        'usb_device_descriptor_patch': im.disasm(0x2FEC7C, 0x2FED20),
        'backend_selector': im.disasm(0xC1970, 0xC1A08),
        'selector_loop_entry': im.disasm(0xB4C20, 0xB4C98),
        'backend_router': im.disasm(0x2FDFA0, 0x2FDFE8),
    }
    rows = {int(r['vma'], 16): r for w in windows.values() for r in w}
    expected = {
        0xB3F04: ('ldr', 'r2, [pc, #0x7c]'),
        0x18B70: ('cmp', 'r0, #1'),
        0x18B74: ('streq', 'r1, [r2]'),
        0x18B78: ('ldr', 'r0, [r2]'),
        0xB4D1C: ('cmp', 'r0, #4'),
        0xB4D20: ('ldrhi', 'r0, [pc, #0x78]'),
        0xB467C: ('cmp', 'r0, #4'),
        0xB4694: ('addhi', 'r0, pc, #0x264'),
        0x1098F8: ('bl', '#0x355660'),
        0x1098FC: ('bl', '#0xb3f04'),
        0x109900: ('movs', 'r4, r0'),
        0x109928: ('bl', '#0x1275a0'),
        0x10992C: ('strh', 'r0, [sp]'),
        0x109930: ('mov', 'r0, r4'),
        0x109934: ('bl', '#0xb4d1c'),
        0x109938: ('strh', 'r0, [sp, #2]'),
        0x109950: ('bl', '#0xf316c'),
        0x109954: ('bl', '#0x182e0'),
        0x109958: ('bl', '#0xb467c'),
        0x109978: ('add', 'r0, r6, #0x84'),
        0x10999C: ('ldr', 'r0, [pc, #0x70]'),
        0x1099B8: ('movne', 'r0, r6'),
        0x1099BC: ('blne', '#0x2fe424'),
        0x2FE424: ('b', '#0x2feba0'),
        0xE144: ('mov', 'r4, r0'),
        0x2FED08: ('strhne', 'r1, [r0, #8]'),
        0x2FED14: ('strhne', 'r1, [r0, #0xa]'),
        0x2FED1C: ('strhne', 'r1, [r0, #0xc]'),
        0xC1970: ('ldr', 'r1, [r4]'),
        0xC1980: ('subs', 'r0, r0, #2'),
        0xC1984: ('beq', '#0xc19d4'),
        0xC19A4: ('mov', 'r0, #5'),
        0xC19A8: ('bl', '#0x150e38'),
        0xC19AC: ('bl', '#0xb3f04'),
        0xC19CC: ('mov', 'r0, #4'),
        0xC19D4: ('mov', 'r5, #5'),
        0xC19DC: ('bl', '#0xfa78'),
        0xC19E0: ('bl', '#0xb3f04'),
        0xC19F8: ('mov', 'r0, r5'),
        0xC19FC: ('bl', '#0xb4cf0'),
        0xB4C50: ('bl', '#0x355660'),
        0xB4C54: ('bl', '#0xc191c'),
        0xB4C58: ('cmp', 'r0, #5'),
        0xB4C70: ('bl', '#0xc191c'),
        0xB4C74: ('cmp', 'r0, r5'),
        0xB4C90: ('blne', '#0xc1938'),
        0x2FDFA0: ('subs', 'r0, r4, #4'),
        0x2FDFC8: ('bl', '#0x30f904'),
        0x2FDFD4: ('bl', '#0x2ff564'),
    }
    for addr, wanted in expected.items():
        row = rows[addr]
        assert (row['mnemonic'], row['operands']) == wanted, (hex(addr), row, wanted)
    assert rows[0xB3F04]['literal']['u32'] == '0xc09b4bbc'
    assert rows[0xB4D20]['literal']['u32'] == '0x0000012e'
    assert im.read(0xB4900, 7) == b'ASDK00\0'
    assert im.read(0xB4D34, 5).hex() == '0104020403'
    assert im.read(0xB46A8, 5).hex() == '0104020403'
    assert im.read(0xC09B4BBC, 4).hex() == '06000000'
    assert im.read(0x12762C, 4).hex() == 'bd2d0000'
    assert im.read(0x150E38, 12).hex() == '000084e50100a0e30ef0a0e1'
    assert im.read(0xFA78, 12).hex() == '0210a0e30100a0e30ef0a0e1'
    assert im.read(0x182E0, 12).hex() == '0010a0e10400a0e10ef0a0e1'
    scan = {}
    for name, blob in im.blobs.items():
        base = BASES[name]
        asdk = occurrences(blob, b'ASDK00')
        pid = occurrences(blob, b'\x2e\x01')
        device_templates = [p - 10 for p in pid
                            if p >= 10 and blob[p-10:p-8] == b'\x12\x01']
        scan[name] = {
            'size': len(blob),
            'asdk_ascii_vma': [f'0x{base+p:08x}' for p in asdk],
            'asdk_utf16le_vma': [f'0x{base+p:08x}' for p in occurrences(blob, 'ASDK00'.encode('utf-16le'))],
            'pid_012e_raw_16bit_count': len(pid),
            'pid_012e_in_18_byte_device_descriptor_vma': [f'0x{base+p:08x}' for p in device_templates],
            'contiguous_vid_pid_2dbd_012e_vma': [f'0x{base+p:08x}' for p in occurrences(blob, b'\xbd\x2d\x2e\x01')],
        }
    assert scan['text']['asdk_ascii_vma'] == [
        '0x000b4900', '0x000bc8b8', '0x000f50bc', '0x000ff23c', '0x00101938']
    assert scan['rodata']['asdk_ascii_vma'] == [
        '0x004405cf', '0x005287e6', '0x00533aac', '0x0054b787']
    assert scan['data']['asdk_ascii_vma'] == []
    assert not any(s['pid_012e_in_18_byte_device_descriptor_vma'] or
                   s['contiguous_vid_pid_2dbd_012e_vma'] for s in scan.values())
    root = Path(__file__).resolve().parents[2]
    factory = json.loads((root / 'open-firmware/evidence/sections/factory_manifest.json').read_text())
    container = (root / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin').read_bytes()
    assert len(container) == factory['source']['size']
    assert hashlib.sha256(container).hexdigest() == factory['source']['sha256']
    stages = {}
    for entry in factory['container']:
        if entry['section_id'] not in ('IPL', 'ND1'):
            continue
        blob = container[entry['body_offset']:entry['end_offset']]
        assert len(blob) == entry['declared_length']
        assert hashlib.sha256(blob).hexdigest() == entry['sha256']
        patterns = (b'ASDK00', b'YI-M1', b'\xbd\x2d\x2e\x01', b'\xbd\x2d\x01\x00')
        hits = {p.hex(): occurrences(blob, p) for p in patterns}
        templates = [p for p in range(len(blob)-17)
                     if blob[p:p+2] == b'\x12\x01' and blob[p+8:p+10] == b'\xbd\x2d']
        assert not any(hits.values()) and not templates
        stages[entry['section_id']] = {
            'length': len(blob), 'sha256': entry['sha256'],
            'pattern_offsets': {p: [f'0x{x:08x}' for x in offsets] for p, offsets in hits.items()},
            'vid_2dbd_device_descriptor_offsets': templates,
        }
    assert set(stages) == {'IPL', 'ND1'}
    selector_loop_callers = im.branch_candidates([0xC1938])['0x000c1938']
    assert [r['vma'] for r in selector_loop_callers] == ['0x000b4c90']
    evidence = {
        'scope': 'offline static identity construction; no firmware execution or camera interaction',
        'canonical_section_sha256': {s['name']: s['output_sha256'] for s in im.manifest['sections']},
        'asserted_instruction_count': len(expected),
        'windows': windows,
        'spans': {f'0x{a:08x}': im.span(a, n) for a, n in [
            (0xB4900, 7), (0xB4D34, 5), (0xB46A8, 5),
            (0xC09B4BBC, 4), (0x12762C, 4), (0x4405CF, 7)]},
        'section_scan': scan,
        'container_sha256': factory['source']['sha256'],
        'saved_stage_scan': stages,
        'direct_a32_selector_loop_callers': selector_loop_callers,
        'limits': [
            'Actual runtime selector and backend values are not captured.',
            'A32 direct windows do not exhaust indirect or ROM paths.',
            'Absence of contiguous descriptor templates does not exclude runtime construction.',
            'ASDK00 strings in rodata cannot be assigned USB roles by proximity alone.',
        ],
    }
    out = Path(__file__).resolve().parents[1] / 'evidence/usb-asdk-identity-195.json'
    out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'evidence': str(out), 'asserted_instructions': len(expected),
                      'scan': {k: {'asdk': len(v['asdk_ascii_vma']),
                                    'pid16_hits': v['pid_012e_raw_16bit_count']}
                               for k, v in scan.items()}}))


if __name__ == '__main__':
    main()
