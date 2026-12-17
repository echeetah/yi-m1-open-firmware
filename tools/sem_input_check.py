#!/usr/bin/env python3
"""Rebuild narrow semaphore proof inputs from the original archive, read-only.

No hardware decoder oracle is supplied. Token provenance records an immediate
producer and ultimate literal/initial-dictionary origin, not a linear mapping
from a decoded VMA into the compressed firmware file.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import zipfile

from m1fw.container import parse_container
from m1fw.sections import parse_secinfo
from m1fw.lzss import decode

ROOT = Path(__file__).resolve().parents[2]
OPEN = ROOT / 'open-firmware'
ZIP = ROOT / 'research/YI-M1-firmware-3.2-int.zip'
BIN = ROOT / 'research/YI-M1-firmware-3.2-int/3.2-int/firmware.bin'
IDENTITIES = {
    'zip': '52e3b0cb6ec5dccb851ab48675ba5bc813c6799631c18a84d8546ef86a422c87',
    'bin': '360dc207fcbd5596b2fbdc63056996ea97fe2a823f289ac1fe6469ebb4bd61b2',
    'text': 'd4473ea20efed283ef1b66da0906656cbae14b94b24cf46283fec1bf9170df65',
    'rodata': '128e19ea68225c984d26e241977dabd7bbdc1ba8a48d137f1748f65ce8197fea',
    'data': '0938ef223fdf0b48b72851b9f909e8b88c46ce6445fd3edcc29afdbd289c71a4',
}
ANCHORS = [
    ('sem_init', 'text', 0x198b78, 32), ('sem_create', 'text', 0x198bbc, 32),
    ('sem_delete', 'text', 0x198cb8, 32), ('sem_signal', 'text', 0x198d64, 32),
    ('sem_release_hook', 'text', 0x198ee4, 8), ('sem_wait', 'text', 0x198eec, 32),
    ('task_terminate', 'text', 0x33e0, 32), ('task_initialize', 'text', 0x3894, 32),
    ('wait_success', 'text', 0x3cf0, 32), ('wait_error', 'text', 0x3d54, 32),
    ('wait_timeout', 'text', 0x3dcc, 32), ('make_wait', 'text', 0x3e1c, 32),
    ('delete_wait', 'text', 0x3ecc, 32), ('gcb_wait', 'text', 0x3f54, 32),
    ('timer_insert', 'text', 0x40fc, 32), ('timer_after', 'text', 0x4148, 32),
    ('timer_tick', 'text', 0x41c8, 32), ('timer_literals', 'text', 0x4298, 8),
    ('tick_wrapper', 'text', 0x4db8, 32), ('dispatch', 'text', 0x4e18, 32),
    ('sem_wait_spec', 'data', 0xc09cf114, 16),
]

def sha(blob): return hashlib.sha256(blob).hexdigest()
def identity(path):
    blob = path.read_bytes()
    return {'path': str(path.relative_to(ROOT)), 'bytes': len(blob), 'sha256': sha(blob)}

def decode_origins(source, length, selected, source_file_offset):
    """Separate scalar implementation with per-byte dependency observations."""
    ring = [0] * 4096
    ultimate = [None] * 4096  # None denotes the assumed initial dictionary.
    prior_output = [None] * 4096
    position = 0xfee
    cursor = 0
    output = bytearray()
    records = {}
    literals = references = initial_reads = overlapping_reads = 0
    while len(output) < length:
        flag_offset = cursor
        flags = source[cursor]; cursor += 1
        for bit in range(8):
            if len(output) == length: break
            token_offset = cursor
            token_start = len(output)
            if (flags >> bit) & 1:
                count, read_index = 1, None
                literal_origin = source_file_offset + cursor
                value = source[cursor]; cursor += 1
                literals += 1
            else:
                low, high = source[cursor:cursor + 2]; cursor += 2
                read_index = low + ((high & 240) << 4)
                count = (high & 15) + 3
                references += 1
            if len(output) + count > length:
                raise AssertionError('Unexpected clipped token for audited image')
            for j in range(count):
                produced = len(output)
                if read_index is None:
                    origin, dependency = literal_origin, None
                else:
                    value = ring[read_index]
                    origin, dependency = ultimate[read_index], prior_output[read_index]
                    initial_reads += dependency is None
                    overlapping_reads += dependency is not None and dependency >= token_start
                if produced in selected:
                    records[produced] = {
                        'decoded_offset': produced, 'value': value,
                        'producer_kind': 'literal' if read_index is None else 'reference',
                        'flag_file_offset': source_file_offset + flag_offset, 'flag_bit': bit,
                        'token_file_offset': source_file_offset + token_offset,
                        'token_bytes_hex': source[token_offset:cursor].hex(),
                        'token_output_start': token_start, 'token_output_length': count,
                        'reference_read_ring_index': read_index,
                        'reference_previous_output_offset': dependency,
                        'ultimate_literal_file_offset': origin,
                        'origin_kind': 'assumed_initial_zero_dictionary' if origin is None else 'compressed_literal',
                    }
                output.append(value)
                ring[position], ultimate[position], prior_output[position] = value, origin, produced
                position = (position + 1) % 4096
                if read_index is not None: read_index = (read_index + 1) % 4096
    assert set(records) == selected
    return bytes(output), records, {
        'consumed': cursor, 'literal_count': literals, 'reference_count': references,
        'clipped_final_token': 0, 'initial_dictionary_read_bytes': initial_reads,
        'within_token_overlap_read_bytes': overlapping_reads,
        'unused_source_hex': source[cursor:].hex(),
    }

def riff_check(blob):
    start = 0x19eca8
    assert blob[start:start + 4] == b'RIFF' and blob[start+8:start+12] == b'WAVE'
    end = start + 8 + struct.unpack_from('<I', blob, start+4)[0]
    assert end <= len(blob)
    cursor = start + 12
    chunks = []
    while cursor < end:
        assert cursor + 8 <= end
        name, length = struct.unpack_from('<4sI', blob, cursor)
        assert cursor + 8 + length <= end
        chunks.append({'decoded_offset': cursor, 'id_hex': name.hex(), 'bytes': length})
        cursor += 8 + length + (length % 2)
    assert cursor == end
    fmt = struct.unpack_from('<HHIIHH', blob, start + 20)
    assert fmt == (1, 1, 48000, 96000, 2, 16)
    return {'start': start, 'end': end, 'chunks': chunks, 'pcm_fields': fmt,
            'scope': 'RIFF bounds/PCM consistency corroborates model, not camera decode'}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--anchor', action='append', default=[], help='name:section:vma:length; numbers accept 0x')
    args = ap.parse_args()
    anchors = list(ANCHORS)
    for spec in args.anchor:
        name, section, address, length = spec.split(':')
        assert section in ('text', 'rodata', 'data')
        anchors.append((name, section, int(address, 0), int(length, 0)))
    zip_identity, bin_identity = identity(ZIP), identity(BIN)
    assert zip_identity['sha256'] == IDENTITIES['zip']
    assert bin_identity['sha256'] == IDENTITIES['bin']
    with zipfile.ZipFile(ZIP) as archive:
        members = [x for x in archive.infolist() if x.filename.rsplit('/', 1)[-1] == 'firmware.bin']
        assert len(members) == 1
        member = members[0]
        original = archive.read(member)  # verifies the ZIP member CRC
        assert original == BIN.read_bytes()
        zip_member = {'name': member.filename, 'crc32': f'{member.CRC:08x}',
                      'header_offset': member.header_offset, 'compression_method': member.compress_type,
                      'compressed_bytes': member.compress_size, 'uncompressed_bytes': member.file_size}
    envelopes = parse_container(original)
    main_image = envelopes[0]
    section_table = main_image.body[0x1000:0x2000]
    table = parse_secinfo(section_table, file_offset=main_image.body_offset+0x1000)
    by_name = {x.name: x for x in table}
    assert by_name['.ROM.vector'].address == 0x10000000
    args.output.mkdir(parents=True, exist_ok=False)
    c_source = OPEN / 'tests/oracle/lzss_ref.c'
    c_binary = args.output / 'lzss-reference'
    cc_cmd = ['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', str(c_source), '-o', str(c_binary)]
    subprocess.run(cc_cmd, check=True, capture_output=True)
    compiler = subprocess.check_output(['cc', '--version'], text=True)
    results, outputs = [], {}
    for section in ('text', 'rodata', 'data'):
        runtime, packed = by_name['.'+section], by_name['.ROM.'+section]
        assert packed.related_record_address == runtime.record_address
        offset = packed.address - by_name['.ROM.vector'].address
        absolute = main_image.body_offset + offset
        compressed = main_image.body[offset:offset + packed.declared_length]
        assert len(compressed) == packed.declared_length
        selected = set()
        for name, anchor_section, address, length in anchors:
            if anchor_section == section:
                assert length > 0 and runtime.address <= address < address+length <= runtime.address+runtime.length
                selected.update(range(address-runtime.address, address-runtime.address+length))
        rebuilt, origins, stats = decode_origins(compressed, runtime.length, selected, absolute)
        library = decode(compressed, runtime.length, reject_clipped=True)
        assert rebuilt == library.data and stats['consumed'] == library.consumed
        assert stats['literal_count'] == library.literal_count and stats['reference_count'] == library.reference_count
        assert sha(rebuilt) == IDENTITIES[section]
        assert rebuilt == (OPEN / f'derived/factory-sequential/{section}.decompressed').read_bytes()
        compressed_path = args.output / f'{section}.compressed'
        compressed_path.write_bytes(compressed)
        c_output = args.output / f'{section}.c-decoded'
        command = [str(c_binary), str(compressed_path), str(c_output), str(runtime.length)]
        c_stats = json.loads(subprocess.check_output(command, text=True))
        assert c_output.read_bytes() == rebuilt
        for key in ('consumed', 'clipped_final_token'):
            assert c_stats[key] == stats[key]
        outputs[section] = rebuilt
        results.append({'name': section, 'runtime_record': runtime.to_dict(), 'packed_record': packed.to_dict(),
                        'source_file_offset': absolute, 'source_length': len(compressed),
                        'source_sha256': sha(compressed), 'decoded_bytes': len(rebuilt), 'decoded_sha256': sha(rebuilt),
                        'scalar_trace_stats': stats, 'independent_c_command': command, 'c_stats': c_stats,
                        'all_three_software_decoders_equal': True,
                        'anchors': [{'name': name, 'vma': address, 'decoded_offset': address-runtime.address,
                                     'bytes': length, 'bytes_hex': rebuilt[address-runtime.address:address-runtime.address+length].hex(),
                                     'byte_provenance': [origins[x] for x in range(address-runtime.address, address-runtime.address+length)]}
                                    for name, sec, address, length in anchors if sec == section]})
    assert outputs['text'][0xcc:0xec] == bytes.fromhex('f053a0e8') * 8
    assert outputs['rodata'][966186:966442] == bytes(range(256))
    assert outputs['data'][185746:186002] == bytes(range(256))
    ipl = next(x for x in envelopes if x.section_id == 'IPL')
    assert sha(ipl.body) == '3513946d8068f6a03706bc5ec142fe45122773b2163ef688806afa7e03012dc4'
    ipl_windows = []
    for label, start, end in [('transfer', 0x79c0, 0x7b64), ('engine', 0x107ac, 0x108d0),
                              ('engine_literals', 0x10958, 0x10960)]:
        raw = ipl.body[start:end]
        ipl_windows.append({'name': label, 'ipl_body_offset': start, 'firmware_file_offset': ipl.body_offset+start,
                            'runtime_vma': 0x23000000+start-0x4000, 'bytes': len(raw), 'sha256': sha(raw), 'hex': raw.hex()})
    assert struct.unpack_from('<II', ipl.body, 0x10958) == (0x301402c0, 0xfee)
    tool_paths = [Path(__file__), c_source, OPEN/'tools/m1fw/container.py', OPEN/'tools/m1fw/sections.py', OPEN/'tools/m1fw/lzss.py']
    report = {'schema': 1, 'scope': 'Original archive to bounded narrow semaphore execution inputs; no device access',
              'status': 'PASS', 'hardware_equivalence': 'not_verified',
              'python': platform.python_version(), 'compiler': compiler, 'c_compile_command': cc_cmd,
              'tool_sources': [identity(p) for p in tool_paths], 'archive': zip_identity, 'archive_member': zip_member,
              'firmware': bin_identity, 'update_sections': [x.to_dict() for x in envelopes],
              'secinfo_record_count': len(table), 'secinfo_records': [x.to_dict() for x in table],
              'sections': results, 'raw_ipl_windows': ipl_windows,
              'structural_checks': {'startup_eight_32byte_stores': True, 'rodata_identity_table': True,
                                    'data_identity_table': True, 'riff': riff_check(outputs['rodata'])},
              'assumptions': ['LZSS 4096 zero-byte dictionary and cursor 0xfee',
                              'LSB-first flags; 1 literal, 0 reference; length nibble+3; sequential overlap copying',
                              'Secinfo linked output length bounds decoding; leftover byte semantics unknown',
                              'ROM.vector-based image-address to main-body-offset mapping conditional on observed loader layout'],
              'limitations': ['Three matching software implementations share a decoding hypothesis, not a silicon oracle',
                              'SUM and ZIP CRC are integrity checks, not manufacturer authentication',
                              'Raw IPL proves constants/instructions; hardware register/initial-dictionary behavior remains unmeasured',
                              'Anchor labels are navigation hypotheses, not recovered vendor symbols',
                              'Full .data runtime hash is not a valid oracle after mutable state changes']}
    (args.output/'provenance.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'status': 'PASS', 'output': str(args.output), 'anchors': len(anchors),
                      'decoded_section_hashes': {k: sha(v) for k, v in outputs.items()},
                      'hardware_equivalence': 'not_verified'}, indent=2))

if __name__ == '__main__': main()
