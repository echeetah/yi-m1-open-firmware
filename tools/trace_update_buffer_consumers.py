#!/usr/bin/env python3
"""Small read-only ARM windows around direct 0x50000000 consumers."""

import argparse
import json
from pathlib import Path

from trusted_image import Image, sha


RANGES = (
    (0x000226c0, 0x00022720),
    (0x00022930, 0x000229c0),
    (0x00023760, 0x00023840),
    (0x00024a40, 0x00024b20),
    (0x00029720, 0x00029ad0),
    (0x0007dc70, 0x0007dd30),
    (0x0007de90, 0x0007df30),
    (0x0007e220, 0x0007e310),
    (0x00029f30, 0x00029f90),
    (0x0018dbb0, 0x0018dc50),
)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if args.out.exists():
        raise FileExistsError(args.out)
    args.out.mkdir(parents=True)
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
    (args.out / "disassembly.txt").write_text("\n".join(lines) + "\n")
    (args.out / "trace.json").write_text(json.dumps({
        "scope": "read-only fixed windows around direct update-buffer constants; no firmware execution",
        "manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "ranges": [[f"0x{x:08x}", f"0x{y:08x}"] for x, y in RANGES],
        "rows": rows,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
