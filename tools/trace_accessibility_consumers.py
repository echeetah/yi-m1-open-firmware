#!/usr/bin/env python3
"""Read-only, bounded windows beyond the accessibility event dispatcher."""

import argparse
import json
from pathlib import Path

from trusted_image import Image


RANGES = (
    (0x1dca50, 0x1dcd00),
    (0x1ddfd0, 0x1de480),
    (0x1f0b40, 0x1f0d90),
    (0x1df380, 0x1df510),
    (0x1d9440, 0x1d9520),
    (0x1ed090, 0x1ed170),
    (0x1cc300, 0x1cc3c0),
    (0x1f1d90, 0x1f1e80),
    (0x1f2310, 0x1f2410),
    (0x1f1b40, 0x1f1d40),
    (0x1d7de0, 0x1d7f30),
    (0x1d9550, 0x1d9650),
    (0x1f21b0, 0x1f22a0),
    (0x19f710, 0x19f840),
    (0x1f1960, 0x1f19c0),
    (0x1f1ae0, 0x1f1b4c),
    (0x19edc0, 0x19f1a0),
    (0x19f560, 0x19f620),
    (0x1df5a0, 0x1df720),
    (0x1e0720, 0x1e08c0),
    (0x1e0620, 0x1e0730),
    (0x1d3450, 0x1d3540),
    (0x1df300, 0x1df380),
    (0x1e0810, 0x1e0950),
    (0x1df040, 0x1df120),
    (0x202160, 0x202240),
    (0x1c4b70, 0x1c4c60),
)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    if a.out.exists():
        raise FileExistsError(a.out)
    a.out.mkdir(parents=True)
    image = Image()
    rows = []
    lines = []
    for start, end in RANGES:
        lines.append(f"\nRANGE 0x{start:08x}..0x{end:08x}")
        for row in image.disasm(start, end):
            rows.append(row)
            lit = row.get("literal", {})
            annotation = f" ; {lit['vma']}={lit['u32']}" if "u32" in lit else ""
            lines.append(f"{row['vma']} off={row['decoded_file_offset']} {row['bytes_hex']} "
                         f"{row['mnemonic']:<9}{row['operands']}{annotation}")
    (a.out / "disassembly.txt").write_text("\n".join(lines) + "\n")
    (a.out / "trace.json").write_text(json.dumps({
        "scope": "fixed static windows from canonical trusted image; no firmware execution",
        "ranges": [[f"0x{x:08x}", f"0x{y:08x}"] for x, y in RANGES],
        "rows": rows,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
