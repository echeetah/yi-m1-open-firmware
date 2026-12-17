#!/usr/bin/env python3
"""Bounded, read-only ARM windows for the accessibility message path."""

import argparse
import json
from pathlib import Path

from trusted_image import Image


RANGES = (
    (0x271b0, 0x273f0),
    (0x26d80, 0x26fa0),
    (0x28280, 0x28490),
    (0x3b4a70, 0x3b4b20),
    (0x19b670, 0x19b710),
    (0x3fd7d0, 0x3fd880),
    (0x2fd870, 0x2fd920),
    (0x19aa40, 0x19ab00),
    (0x19cba0, 0x19cd80),
    (0x26ec0, 0x26f80),
    (0x1f2a80, 0x1f2bf0),
    (0x19c7b0, 0x19c860),
    (0x1d9730, 0x1d9810),
    (0x1f1900, 0x1f19e0),
    (0x1b06a0, 0x1b0750),
    (0x1da170, 0x1da2f0),
    (0x1dc9a0, 0x1dca50),
    (0x1ddf70, 0x1de050),
)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    if a.out.exists():
        raise FileExistsError(a.out)
    a.out.mkdir(parents=True)
    im = Image()
    rows = []
    lines = []
    for start, end in RANGES:
        lines.append(f"\nRANGE 0x{start:08x}..0x{end:08x}")
        for row in im.disasm(start, end):
            rows.append(row)
            lit = row.get("literal", {})
            annotation = f" ; {lit['vma']}={lit['u32']}" if "u32" in lit else ""
            lines.append(f"{row['vma']} off={row['decoded_file_offset']} {row['bytes_hex']} "
                         f"{row['mnemonic']:<9}{row['operands']}{annotation}")
    (a.out / "disassembly.txt").write_text("\n".join(lines) + "\n")
    (a.out / "trace.json").write_text(json.dumps({
        "scope": "read-only fixed windows, canonical trusted image; no firmware execution",
        "ranges": [[f"0x{x:08x}", f"0x{y:08x}"] for x, y in RANGES],
        "rows": rows,
        "branches_to_path": im.branch_candidates([0x273f0, 0x27308, 0x27234]),
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
