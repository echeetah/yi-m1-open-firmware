#!/usr/bin/env python3
"""Read-only bounded inspection of the accessibility listener boundary."""

import argparse
import json
import struct
from pathlib import Path

from trusted_image import BASES, Image


RANGES = (
    (0x1d3c80, 0x1d3e50),
    (0x1d5688, 0x1d5790),
    (0x1da4c0, 0x1da600),
    (0x1ded00, 0x1df040),
    (0x1e085c, 0x1e0b00),
    (0x1e0d30, 0x1e0df0),
    (0x1e30d0, 0x1e3170),
    (0x1e7874, 0x1e7920),
)


def aligned_occurrences(image, value):
    needle = struct.pack("<I", value)
    rows = []
    for section, blob in image.blobs.items():
        for offset in range(0, len(blob) - 3, 4):
            if blob[offset:offset + 4] == needle:
                rows.append(image.span(BASES[section] + offset, 4))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        raise FileExistsError(args.out)
    args.out.mkdir(parents=True)
    image = Image()
    lines = []
    rows = []
    for start, end in RANGES:
        lines.append(f"\nRANGE 0x{start:08x}..0x{end:08x}")
        for row in image.disasm(start, end):
            rows.append(row)
            literal = row.get("literal", {})
            annotation = f" ; {literal['vma']}={literal['u32']}" if "u32" in literal else ""
            lines.append(f"{row['vma']} off={row['decoded_file_offset']} {row['bytes_hex']} "
                         f"{row['mnemonic']:<9}{row['operands']}{annotation}")
    (args.out / "disassembly.txt").write_text("\n".join(lines) + "\n")
    (args.out / "trace.json").write_text(json.dumps({
        "scope": "canonical trusted sections; fixed ARM windows and aligned literal occurrences, no firmware execution",
        "ranges": [[f"0x{a:08x}", f"0x{b:08x}"] for a, b in RANGES],
        "rows": rows,
        "literal_occurrences": {
            f"0x{value:08x}": aligned_occurrences(image, value)
            for value in (0xc14575f4, 0x1def3c, 0x1e081c, 0x1e0920, 0x1e097c, 0x1e0d30)
        },
        "branches": image.branch_candidates((0x1def3c, 0x1e085c, 0x1e081c, 0x1e0920,
                                              0x1e097c, 0x1e0d30)),
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
