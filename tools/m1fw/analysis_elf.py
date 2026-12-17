"""Build a derived ELF analysis carrier with exact initialized runtime sections.

This is neither a vendor ELF nor a loadable update. Flags are analyst-selected
section roles, not inferred CPU access permissions. BSS and unknown regions are
omitted to avoid presenting fabricated initialization bytes as original data.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

from .container import parse_container
from .sections import parse_secinfo, SectionTableError
from .lzss import decode


@dataclass(frozen=True)
class Region:
    name: str
    address: int
    data: bytes
    executable: bool = False
    writable: bool = False


def build_elf(regions: list[Region], *, entry: int) -> tuple[bytes, list[dict]]:
    """Emit ELF32 little-endian ARM with matching PT_LOAD and section headers."""
    regions = sorted(regions, key=lambda region: region.address)
    if not regions or len(regions) > 1024:
        raise ValueError('need 1..1024 nonempty regions')
    seen: set[str] = set()
    previous_end = 0
    for region in regions:
        if not region.data or not 0 <= region.address < 2**32 or region.address + len(region.data) > 2**32:
            raise ValueError('empty or wrapping region')
        if region.address < previous_end or region.name in seen:
            raise ValueError('overlapping regions or duplicate names')
        if region.address % 4:
            raise ValueError('only word-aligned runtime regions supported')
        region.name.encode('ascii')
        if not region.name or '\0' in region.name:
            raise ValueError('invalid ELF section name')
        seen.add(region.name)
        previous_end = region.address + len(region.data)
    if not any(r.executable and r.address <= entry < r.address + len(r.data) for r in regions):
        raise ValueError('entry must lie in an executable region')
    names = bytearray(b'\0')
    name_offsets = {}
    for name in [r.name for r in regions] + ['.shstrtab']:
        if name in name_offsets:
            raise ValueError('reserved or duplicate section name')
        name_offsets[name] = len(names)
        names.extend(name.encode('ascii') + b'\0')
    image = bytearray(52 + 32 * len(regions))
    program_headers, section_headers, metadata = [], [bytes(40)], []
    for region in regions:
        image.extend(bytes((-len(image)) % 4))
        offset = len(image)
        image.extend(region.data)
        pflags = 4 | (1 if region.executable else 0) | (2 if region.writable else 0)
        sflags = 2 | (4 if region.executable else 0) | (1 if region.writable else 0)
        program_headers.append(struct.pack('<8I', 1, offset, region.address, region.address,
                                           len(region.data), len(region.data), pflags, 4))
        section_headers.append(struct.pack('<10I', name_offsets[region.name], 1, sflags,
                                           region.address, offset, len(region.data), 0, 0, 4, 0))
        metadata.append({'name': region.name, 'vma': region.address, 'file_offset': offset,
                         'length': len(region.data), 'sha256': hashlib.sha256(region.data).hexdigest(),
                         'elf_permission_policy': 'analyst_selected_section_role', 'p_flags': pflags})
    string_offset = len(image)
    image.extend(names)
    section_headers.append(struct.pack('<10I', name_offsets['.shstrtab'], 3, 0, 0,
                                       string_offset, len(names), 0, 0, 1, 0))
    image.extend(bytes((-len(image)) % 4))
    section_offset = len(image)
    image.extend(b''.join(section_headers))
    # No EABI/ABI claims: zero flags and System V identification are a carrier.
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)
    image[:52] = struct.pack('<16sHHIIIIIHHHHHH', ident, 2, 40, 1, entry, 52,
                             section_offset, 0, 52, 32, len(regions), 40,
                             len(section_headers), len(section_headers) - 1)
    image[52:52 + 32 * len(regions)] = b''.join(program_headers)
    return bytes(image), metadata


def firmware_elf(container: bytes) -> tuple[bytes, dict]:
    """Derive only the seven known initialized mappings of the observed image."""
    envelopes = parse_container(container)
    main = envelopes[0]
    table = parse_secinfo(main.body[0x1000:0x2000])
    by_name = {record.name: record for record in table}
    allowed = {'.vector', '.itcm', '.secinfo', '.syscall', '.text', '.rodata', '.data'}
    if by_name['.ROM.vector'].address != 0x10000000:
        raise SectionTableError('unsupported ROM vector base')
    regions, sources = [], []
    for name in sorted(allowed):
        runtime, rom = by_name[name], by_name['.ROM' + name]
        if rom.related_record_address != runtime.record_address:
            raise SectionTableError(f'unexpected link for {name}')
        offset = rom.address - 0x10000000
        if offset < 0 or rom.length > len(main.body) - offset:
            raise SectionTableError(f'source outside main envelope: {name}')
        source = main.body[offset:offset + rom.length]
        compressed = not (rom.flags & 0x30) and rom.length != runtime.length
        if compressed:
            decoded = decode(source, runtime.length, reject_clipped=True)
            body = decoded.data
        else:
            if rom.length != runtime.length:
                raise SectionTableError('direct load has inconsistent source/output length')
            body = source
        regions.append(Region(name, runtime.address, body,
                              executable=name in {'.vector', '.itcm', '.syscall', '.text'},
                              writable=name == '.data'))
        sources.append({'name': name, 'container_file_offset': main.body_offset + offset,
                        'source_length': len(source), 'source_sha256': hashlib.sha256(source).hexdigest(),
                        'output_length': len(body), 'model': 'sequential-zero-ring-v1' if compressed else 'direct_copy',
                        'related_record_address': rom.related_record_address})
    elf, mappings = build_elf(regions, entry=by_name['.text'].address)
    return elf, {'status': 'derived_analysis_carrier_not_flash_image',
                 'container_sha256': hashlib.sha256(container).hexdigest(),
                 'elf_sha256': hashlib.sha256(elf).hexdigest(), 'entry': by_name['.text'].address,
                 'hardware_equivalence': 'not_verified', 'bss_and_unknown_regions': 'omitted',
                 'sources': sources, 'mappings': mappings}
