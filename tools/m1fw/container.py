"""Read-only parser for YI M1 ASCII update envelopes; no target execution.

The outer SUM is an unsigned byte sum, not a cryptographic authentication check.
No decompression, image modification, or camera communication is performed here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
from pathlib import Path
import zipfile

HEADER_SIZE = 256
_MAX_U32 = (1 << 32) - 1
_TOKEN = re.compile(r"[A-Za-z0-9_.-]+\Z")
_DECIMAL = re.compile(r"[0-9]+\Z")


class ContainerError(ValueError):
    """An update envelope is malformed, truncated, ambiguous, or fails SUM."""


@dataclass(frozen=True)
class UpdateSection:
    index: int
    section_id: str | None
    header_offset: int
    body_offset: int
    declared_length: int
    declared_sum: int
    calculated_sum: int
    device_id: str
    version: str
    dvr: str | None
    target_offset: int | None
    following_section_ids: tuple[str, ...]
    raw_header: str
    sha256: str
    body: bytes = field(repr=False, compare=False)

    @property
    def end_offset(self) -> int:
        return self.body_offset + self.declared_length

    def to_dict(self) -> dict:
        """JSON-ready metadata. Body bytes are deliberately omitted."""
        return {
            "index": self.index, "section_id": self.section_id,
            "header_offset": self.header_offset, "body_offset": self.body_offset,
            "end_offset": self.end_offset, "declared_length": self.declared_length,
            "declared_sum": self.declared_sum, "calculated_sum": self.calculated_sum,
            "sum_valid": self.declared_sum == self.calculated_sum,
            "device_id": self.device_id, "version": self.version, "dvr": self.dvr,
            "target_offset": self.target_offset,
            "following_section_ids": list(self.following_section_ids),
            "raw_header": self.raw_header, "sha256": self.sha256,
        }


def _header(raw: bytes, offset: int) -> dict:
    if len(raw) != HEADER_SIZE:
        raise ContainerError(f"truncated header at file offset {offset:#x}")
    # YI M1 headers use ASCII text and spaces/CR/LF, not C-string termination.
    if any(byte not in (10, 13) and not 32 <= byte <= 126 for byte in raw):
        raise ContainerError(f"non-ASCII/control byte in header at {offset:#x}")
    text = raw.decode("ascii").strip(" \r\n")
    # A line terminator may occur after text, never inside a token sequence.
    if "\r" in text or "\n" in text:
        raise ContainerError(f"embedded header newline at {offset:#x}")
    tokens = text.split()
    if not tokens:
        raise ContainerError(f"empty header at {offset:#x}")
    section_id = None
    if "=" not in tokens[0]:
        section_id = tokens.pop(0)
        if not _TOKEN.fullmatch(section_id):
            raise ContainerError(f"invalid section ID at {offset:#x}")
    if not tokens or not tokens[0].startswith("LENGTH="):
        raise ContainerError(f"missing leading LENGTH at {offset:#x}")
    if len(tokens) < 2 or "=" in tokens[1] or not _TOKEN.fullmatch(tokens[1]):
        raise ContainerError(f"missing device ID at {offset:#x}")
    device_id = tokens[1]
    values: dict[str, str] = {}
    following: list[str] = []
    for token in [tokens[0], *tokens[2:]]:
        if "=" in token:
            key, value = token.split("=", 1)
            if key not in {"LENGTH", "VER", "DVR", "SUM", "OFFSET"}:
                raise ContainerError(f"unknown header key {key!r} at {offset:#x}")
            if key in values or not value:
                raise ContainerError(f"duplicate/empty header key {key!r} at {offset:#x}")
            if following:
                raise ContainerError(f"key after following-section IDs at {offset:#x}")
            values[key] = value
        else:
            if not _TOKEN.fullmatch(token) or token in following:
                raise ContainerError(f"invalid/duplicate following-section ID at {offset:#x}")
            following.append(token)
    missing = {"LENGTH", "VER", "SUM"} - values.keys()
    if missing:
        raise ContainerError(f"missing keys {sorted(missing)} at {offset:#x}")
    for key in ("LENGTH", "SUM", "OFFSET"):
        if key in values:
            value = values[key]
            if not _DECIMAL.fullmatch(value) or len(value) > 10 or int(value) > _MAX_U32:
                raise ContainerError(f"invalid unsigned decimal {key} at {offset:#x}")
    for key in ("VER", "DVR"):
        if key in values and not _TOKEN.fullmatch(values[key]):
            raise ContainerError(f"invalid {key} token at {offset:#x}")
    return {
        "section_id": section_id, "declared_length": int(values["LENGTH"]),
        "declared_sum": int(values["SUM"]), "device_id": device_id,
        "version": values["VER"], "dvr": values.get("DVR"),
        "target_offset": int(values["OFFSET"]) if "OFFSET" in values else None,
        "following_section_ids": tuple(following), "raw_header": text,
    }


def parse_container(data: bytes, *, verify_sum: bool = True) -> list[UpdateSection]:
    """Parse every envelope, checking exact bounds, identities, IDs, and SUM.

    ``verify_sum=False`` is a forensic inspection mode only; ``sum_valid`` still
    records mismatches. All structural checks remain active. No implicit padding
    or trailing bytes are accepted. Values refer to the supplied update byte stream.
    """
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not data:
        raise ContainerError("empty update container")
    sections: list[UpdateSection] = []
    offset = 0
    while offset < len(data):
        header = _header(data[offset:offset + HEADER_SIZE], offset)
        start = offset + HEADER_SIZE
        length = header["declared_length"]
        if length > len(data) - start:
            raise ContainerError(f"truncated body at {start:#x}: declared {length}, available {len(data)-start}")
        body = data[start:start + length]
        actual = sum(body) & _MAX_U32
        if verify_sum and actual != header["declared_sum"]:
            raise ContainerError(f"SUM mismatch for section {len(sections)}: declared {header['declared_sum']}, calculated {actual}")
        sections.append(UpdateSection(
            index=len(sections), header_offset=offset, body_offset=start,
            calculated_sum=actual, body=body, sha256=hashlib.sha256(body).hexdigest(),
            **header,
        ))
        offset = start + length
    first = sections[0]
    if first.section_id is not None:
        raise ContainerError("first YI M1 envelope must be the unnamed main image")
    for section in sections[1:]:
        if section.section_id is None:
            raise ContainerError("following envelope is missing a section ID")
        if ((section.device_id, section.version) != (first.device_id, first.version) or
                (section.dvr is not None and section.dvr != first.dvr)):
            raise ContainerError("device/version/DVR differs between envelopes")
        if section.following_section_ids:
            raise ContainerError("only the first envelope may declare following-section IDs")
    actual_ids = tuple(section.section_id for section in sections[1:])
    if actual_ids != first.following_section_ids:
        raise ContainerError(f"following-section IDs differ: declared {first.following_section_ids}, found {actual_ids}")
    return sections


def read_container_input(path: str | Path, *, zip_member: str | None = None,
                         max_bytes: int = 512 * 1024 * 1024) -> bytes:
    """Read a binary or one explicitly selected/unambiguous ZIP firmware.bin.

    Reads archive members in memory; never extracts paths to disk. ZIP CRC is
    checked by zipfile. The decompressed-size cap also applies to ordinary files.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    source = Path(path)
    if zipfile.is_zipfile(source):
        try:
            with zipfile.ZipFile(source) as archive:
                members = archive.infolist()
                candidates = [info for info in members if not info.is_dir() and
                              (info.filename == zip_member if zip_member is not None
                               else info.filename.replace("\\", "/").rsplit("/", 1)[-1] == "firmware.bin")]
                if len(candidates) != 1:
                    raise ContainerError(f"ZIP firmware selection is ambiguous or missing ({len(candidates)} matches)")
                info = candidates[0]
                if info.file_size > max_bytes:
                    raise ContainerError("ZIP member exceeds decompressed-size limit")
                if info.flag_bits & 1:
                    raise ContainerError("encrypted ZIP members are unsupported")
                with archive.open(info) as stream:
                    data = stream.read(max_bytes + 1)
                if len(data) > max_bytes or len(data) != info.file_size:
                    raise ContainerError("ZIP member size does not match declared size/limit")
                return data
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as error:
            raise ContainerError(f"invalid/unsupported ZIP: {error}") from error
    if zip_member is not None:
        raise ContainerError("zip_member was supplied for a non-ZIP input")
    with source.open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ContainerError("input exceeds size limit")
    return data
