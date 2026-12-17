"""Read-only inspection and explicitly model-based extraction CLI."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

from .container import ContainerError, parse_container, read_container_input
from .sections import SectionTableError, parse_ptbl, parse_secinfo, secinfo_metadata
from .lzss import DecodeError, decode, encode
from .analysis_elf import firmware_elf


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load(path: Path, member: str | None):
    data = read_container_input(path, zip_member=member)
    envelopes = parse_container(data)
    main = envelopes[0]
    # Fixed location is supported only for the observed YI M1 secinfo layout.
    if len(main.body) < 0x2000:
        raise SectionTableError("main image is too small for the supported secinfo location")
    table = main.body[0x1000:0x2000]
    records = parse_secinfo(table, base=0x1000, file_offset=main.body_offset + 0x1000)
    return data, envelopes, table, records


def inspect(path: Path, member: str | None) -> dict:
    data, envelopes, table, records = load(path, member)
    partition = next((s for s in envelopes if s.section_id == 'PTBL'), None)
    return {'input_path': str(path.resolve()), 'zip_member_selection': member,
            'container_sha256': sha(data), 'container_length': len(data),
            'update_sections': [s.to_dict() for s in envelopes],
            'secinfo': secinfo_metadata(table, records, base=0x1000,
                                        file_offset=envelopes[0].body_offset + 0x1000),
            'sections': [s.to_dict() for s in records],
            'partition_table': parse_ptbl(partition.body, file_offset=partition.body_offset).to_dict()
                               if partition else None,
            'status': 'static_container_and_linked_tables_only'}


def source_spans(main, records, selected: list[str]):
    by_name = {record.name: record for record in records}
    for name in selected:
        if name not in ('.text', '.rodata', '.data'):
            raise SectionTableError(f"unsupported extraction section {name!r}")
        runtime, packed = by_name[name], by_name['.ROM' + name]
        if packed.related_record_address != runtime.record_address:
            raise SectionTableError(f"load record does not point to {name}")
        if packed.flags & 0x30 or packed.declared_length == runtime.declared_length:
            raise SectionTableError(f"{name} does not select the observed IPL compression path")
        # In the observed image the ROM vector base maps to main image offset 0.
        vector_base = by_name['.ROM.vector'].address
        if vector_base != 0x10000000:
            raise SectionTableError("unsupported ROM vector base")
        offset = packed.address - vector_base
        length = packed.declared_length
        if offset < 0 or offset > len(main.body) or length > len(main.body) - offset:
            raise SectionTableError(f"compressed source for {name} leaves main image")
        yield name, runtime, packed, offset, main.body[offset:offset + length]


def extract(path: Path, member: str | None, directory: Path, names: list[str],
            roundtrip: bool) -> dict:
    if len(set(names)) != len(names):
        raise SectionTableError("duplicate extraction section selection")
    data, envelopes, _, records = load(path, member)
    report = {'container_sha256': sha(data), 'decoder': 'sequential-zero-ring-v1',
              'hardware_equivalence': 'not_verified',
              'output_length_authority': 'linked_secinfo_record_confirmed_in_IPL',
              'sections': []}
    # Compute all outputs before creating files; existing output is never replaced.
    outputs = []
    for name, runtime, packed, offset, compressed in source_spans(envelopes[0], records, names):
        result = decode(compressed, runtime.declared_length)
        entry = {'name': name, 'vma': runtime.address,
                 'source_file_offset': envelopes[0].body_offset + offset,
                 'source_length': len(compressed), 'source_sha256': sha(compressed),
                 'runtime_record_address': runtime.record_address,
                 'load_record_address': packed.record_address,
                 'output_length': len(result.data), 'output_sha256': sha(result.data),
                 'consumed': result.consumed, 'unused_source_bytes': len(compressed) - result.consumed,
                 'clipped_final_token': result.clipped_final_token,
                 'literal_count': result.literal_count, 'reference_count': result.reference_count}
        if roundtrip:
            encoded = encode(result.data)
            decoded = decode(encoded, len(result.data), reject_clipped=True)
            if decoded.data != result.data or decoded.consumed != len(encoded):
                raise DecodeError(f"roundtrip failed for {name}")
            entry['recompression'] = {'length': len(encoded), 'sha256': sha(encoded),
                                      'original_length': len(compressed),
                                      'fits_original_compressed_length': len(encoded) <= len(compressed),
                                      'python_roundtrip_equal': True,
                                      'status': 'software_model_only_not_a_boot_test'}
        report['sections'].append(entry)
        outputs.append((name[1:] + '.decompressed', result.data))
    if roundtrip:
        return report
    directory = directory.resolve()
    if directory.exists():
        raise FileExistsError(f"output directory already exists: {directory}")
    directory.mkdir(parents=True)
    for filename, body in outputs:
        with (directory / filename).open('xb') as stream:
            stream.write(body)
    with (directory / 'provenance.json').open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for command in ('inspect', 'extract', 'roundtrip-check', 'analysis-elf'):
        child = sub.add_parser(command)
        child.add_argument('input', type=Path)
        child.add_argument('--zip-member')
        if command != 'inspect':
            child.add_argument('--decoder', required=True, choices=['sequential'],
                               help='explicitly select the unverified hardware model')
            child.add_argument('--section', action='append', choices=['.text', '.rodata', '.data'])
        if command in ('extract', 'analysis-elf'):
            child.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'inspect':
            report = inspect(args.input, args.zip_member)
        elif args.command == 'analysis-elf':
            if args.output.suffix.lower() != '.elf':
                raise ValueError('analysis carrier output must use the .elf suffix')
            sidecar = args.output.with_suffix('.provenance.json')
            if args.output.exists() or sidecar.exists():
                raise FileExistsError('ELF or provenance output already exists')
            if args.section:
                raise ValueError('analysis-elf always maps all seven initialized sections')
            elf, report = firmware_elf(read_container_input(args.input, zip_member=args.zip_member))
            encoded_report = json.dumps(report, indent=2) + '\n'
            with args.output.open('xb') as stream:
                stream.write(elf)
            with sidecar.open('x') as stream:
                stream.write(encoded_report)
        else:
            report = extract(args.input, args.zip_member, getattr(args, 'output', Path('.')),
                             args.section or ['.text', '.rodata', '.data'],
                             args.command == 'roundtrip-check')
    except (OSError, ValueError, KeyError) as error:
        print(f'm1fw: {error}', file=sys.stderr)
        return 2
    json.dump(report, sys.stdout, indent=2)
    print()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
