"""Bounded parsers for the uncompressed YI M1 section and partition tables.

Raw words are preserved. CP15/MMIO semantics, NAND page geometry, partition names,
permission meanings, and hardware acceptance are deliberately not inferred here.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import struct

_U32_LIMIT = 1 << 32


class SectionTableError(ValueError):
    """A section/partition table is malformed or outside the supplied byte range."""


def _bounds(data: bytes, offset: int, count: int, label: str) -> None:
    if offset < 0 or count < 0 or offset > len(data) or count > len(data) - offset:
        raise SectionTableError(f"{label} is truncated/out of bounds at {offset:#x}")


def _parameters(data: bytes, base: int, file_offset: int) -> None:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not 0 <= base < _U32_LIMIT or base + len(data) > _U32_LIMIT:
        raise ValueError("base and input extent must fit the 32-bit address space")
    if file_offset < 0:
        raise ValueError("file_offset must be nonnegative")


@dataclass(frozen=True)
class SectionRecord:
    index: int
    name: str
    record_offset: int
    record_address: int
    record_size: int
    name_offset: int
    name_address: int
    next_record_address: int
    address: int
    declared_length: int
    flags: int
    related_record_address: int
    raw_words: tuple[int, ...]
    virtual_address: int
    load_address: int | None = None
    load_length: int | None = None
    load_record_address: int | None = None
    load_mapping_status: str = "not_identified"

    @property
    def length(self) -> int:
        return self.declared_length

    @property
    def vma(self) -> int:
        return self.virtual_address

    @property
    def lma(self) -> int | None:
        return self.load_address

    def to_dict(self) -> dict:
        return {
            "index": self.index, "name": self.name,
            "record_offset": self.record_offset, "record_address": self.record_address,
            "record_size": self.record_size, "name_offset": self.name_offset,
            "name_address": self.name_address,
            "next_record_address": self.next_record_address,
            "address": self.address, "declared_length": self.declared_length,
            "flags": self.flags, "related_record_address": self.related_record_address,
            "raw_words": list(self.raw_words),
            "virtual_address": self.virtual_address, "load_address": self.load_address,
            "load_length": self.load_length, "load_record_address": self.load_record_address,
            "load_mapping_status": self.load_mapping_status,
        }


def parse_secinfo(data: bytes, *, base: int = 0x1000,
                  file_offset: int = 0) -> list[SectionRecord]:
    """Follow the table's next/name pointers, never a guessed record stride.

    ``base`` is the logical address corresponding to data[0] (factory: 0x1000).
    ``file_offset`` locates data[0] in a parent artifact, solely for provenance.
    Each record has six little-endian words and an ASCII NUL-terminated name.
    The current supported layout stores ascending, aligned records, ending with a
    zero next pointer. ROM-to-runtime links are recorded as structural inferences.
    Any trailer word remains uninterpreted; outer-envelope SUM is checked elsewhere.
    """
    _parameters(data, base, file_offset)
    if len(data) < 28:
        raise SectionTableError("section table is too short for one named record")
    records: list[SectionRecord] = []
    seen: set[int] = set()
    names: set[str] = set()
    offset = 0
    while True:
        if offset in seen:
            raise SectionTableError(f"section pointer cycle at {base+offset:#x}")
        seen.add(offset)
        _bounds(data, offset, 24, "section record")
        words = struct.unpack_from("<6I", data, offset)
        next_pointer, name_pointer, address, length, flags, related = words
        if address + length > _U32_LIMIT:
            raise SectionTableError(f"section memory extent wraps at {base+offset:#x}")
        if next_pointer:
            next_offset = next_pointer - base
            if next_offset in seen:
                raise SectionTableError(f"section pointer cycle at {next_pointer:#x}")
            if next_offset % 4 or next_offset <= offset + 24:
                raise SectionTableError(f"nonascending/unaligned next pointer {next_pointer:#x}")
            _bounds(data, next_offset, 24, "next section record")
            record_end = next_offset
        else:
            next_offset = None
            record_end = len(data)
        name_start = name_pointer - base
        if name_start < offset + 24 or name_start >= record_end:
            raise SectionTableError(f"name pointer leaves record at {base+offset:#x}")
        nul = data.find(b"\0", name_start, record_end)
        if nul < 0:
            raise SectionTableError(f"unterminated section name at {name_pointer:#x}")
        raw_name = data[name_start:nul]
        if not raw_name.startswith(b".") or any(not 33 <= value <= 126 for value in raw_name):
            raise SectionTableError(f"invalid ASCII section name at {name_pointer:#x}")
        name = raw_name.decode("ascii")
        if name in names:
            raise SectionTableError(f"duplicate section name {name!r}")
        names.add(name)
        aligned_end = (nul + 4) & ~3
        _bounds(data, nul + 1, aligned_end - nul - 1, "name alignment")
        if aligned_end > record_end:
            raise SectionTableError("section name alignment exceeds record")
        if any(data[nul + 1:aligned_end]):
            raise SectionTableError("nonzero section name alignment padding")
        records.append(SectionRecord(
            index=len(records), name=name, record_offset=file_offset+offset,
            record_address=base+offset,
            record_size=(record_end-offset if next_pointer else aligned_end-offset),
            name_offset=file_offset+name_start, name_address=name_pointer,
            next_record_address=next_pointer, address=address, declared_length=length,
            flags=flags, related_record_address=related, raw_words=words,
            virtual_address=address,
        ))
        if next_offset is None:
            break
        offset = next_offset
    # The self-descriptor identifies the logical table extent, excluding block fill.
    self_records = [record for record in records if record.name == ".secinfo" and record.address == base]
    if self_records:
        extent = self_records[0].declared_length
        if extent > len(data) or extent < records[-1].record_offset-file_offset+records[-1].record_size:
            raise SectionTableError(".secinfo self-declared extent is truncated/inconsistent")
        if any(record.record_offset-file_offset+record.record_size > extent for record in records):
            raise SectionTableError("record leaves .secinfo self-declared extent")
    by_address = {record.record_address: record for record in records}
    inverse: dict[int, SectionRecord] = {}
    for record in records:
        if not record.related_record_address:
            continue
        if record.related_record_address not in by_address:
            raise SectionTableError(f"related record pointer is not a record start: {record.related_record_address:#x}")
        if record.related_record_address == record.record_address:
            raise SectionTableError("self-referential related record")
        if by_address[record.related_record_address].related_record_address:
            raise SectionTableError("chained/cyclic related-record mapping is unsupported")
        if record.related_record_address in inverse:
            raise SectionTableError("ambiguous multiple load-record links to one runtime record")
        inverse[record.related_record_address] = record
    resolved = []
    for record in records:
        if record.related_record_address:
            target = by_address[record.related_record_address]
            resolved.append(replace(record, virtual_address=target.address,
                                    load_address=record.address, load_length=record.declared_length,
                                    load_record_address=record.record_address,
                                    load_mapping_status="inferred_from_record_link"))
        elif record.record_address in inverse:
            load = inverse[record.record_address]
            resolved.append(replace(record, load_address=load.address,
                                    load_length=load.declared_length, load_record_address=load.record_address,
                                    load_mapping_status="inferred_from_record_link"))
        else:
            resolved.append(record)
    return resolved


def secinfo_metadata(data: bytes, records: list[SectionRecord], *,
                     base: int = 0x1000, file_offset: int = 0) -> dict:
    """Expose the declared table extent and uninterpreted trailing bytes."""
    _parameters(data, base, file_offset)
    if not records:
        raise SectionTableError("no section records")
    end = records[-1].record_offset-file_offset+records[-1].record_size
    own = next((record for record in records if record.name == ".secinfo" and record.address == base), None)
    extent = own.declared_length if own else end
    _bounds(data, end, extent-end, "section-table trailer")
    return {"base": base, "file_offset": file_offset, "record_count": len(records),
            "records_end_offset": file_offset+end, "declared_table_length": own.declared_length if own else None,
            "trailer_offset": file_offset+end, "trailer_hex": data[end:extent].hex(),
            "trailer_semantics": "unknown", "supplied_length": len(data)}


@dataclass(frozen=True)
class PartitionRecord:
    index: int
    record_offset: int
    partition_id: int
    flags_a: int
    flags_b: int
    ram_address: int
    start_unit: int
    unit_count: int
    raw_words: tuple[int, ...]

    def to_dict(self) -> dict:
        return {"index": self.index, "record_offset": self.record_offset,
                "partition_id": self.partition_id, "flags_a": self.flags_a,
                "flags_b": self.flags_b, "ram_address": self.ram_address,
                "start_unit": self.start_unit, "unit_count": self.unit_count,
                "raw_words": list(self.raw_words),
                "field_semantics_status": "layout_observed_semantics_partly_inferred"}


@dataclass(frozen=True)
class PartitionTable:
    file_offset: int
    version: int
    declared_count: int
    records: tuple[PartitionRecord, ...]
    padding_length: int

    @property
    def entries(self) -> tuple[PartitionRecord, ...]:
        return self.records

    def to_dict(self) -> dict:
        return {"magic": "@PEI", "file_offset": self.file_offset,
                "version": self.version, "declared_count": self.declared_count,
                "record_size": 24, "padding_length": self.padding_length,
                "unit_bytes": None, "unit_bytes_status": "not_encoded_in_table",
                "records": [record.to_dict() for record in self.records]}


def parse_ptbl(data: bytes, *, file_offset: int = 0) -> PartitionTable:
    """Parse @PEI v1, count-bounded six-word (24-byte) records.

    The table does not encode NAND page size. Start/count are kept in raw units.
    Trailing block padding must be zero; no auto-discovery of arbitrary tables.
    """
    _parameters(data, 0, file_offset)
    _bounds(data, 0, 12, "PTBL header")
    magic, version, count = struct.unpack_from("<4sII", data)
    if magic != b"@PEI":
        raise SectionTableError("invalid PTBL magic")
    if version != 1:
        raise SectionTableError(f"unsupported PTBL version {version}")
    if count == 0:
        raise SectionTableError("PTBL declares no records")
    if count > (len(data)-12)//24:
        raise SectionTableError("PTBL count exceeds supplied bytes")
    records = []
    seen: set[int] = set()
    for index in range(count):
        offset = 12+index*24
        words = struct.unpack_from("<6I", data, offset)
        partition_id, flags_a, flags_b, ram, start, units = words
        if partition_id in seen:
            raise SectionTableError(f"duplicate PTBL partition ID {partition_id:#x}")
        if not partition_id:
            raise SectionTableError("zero PTBL partition ID")
        if start + units > _U32_LIMIT:
            raise SectionTableError("PTBL start/count wrap 32-bit units")
        seen.add(partition_id)
        records.append(PartitionRecord(index, file_offset+offset, partition_id,
                                       flags_a, flags_b, ram, start, units, words))
    end = 12+24*count
    if any(data[end:]):
        raise SectionTableError("nonzero bytes after declared PTBL records")
    return PartitionTable(file_offset, version, count, tuple(records), len(data)-end)
