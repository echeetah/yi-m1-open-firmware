#!/usr/bin/env python3
"""Read-only, bounded instruction windows for the LENS_FW.lin file-task path."""

import argparse
import json
from pathlib import Path

from trusted_image import Image, sha


RANGES = (
    (0x00020d00, 0x00020e10),
    (0x000227f0, 0x00022950),
    (0x00023f80, 0x00024140),
    (0x00024b80, 0x00024c40),
    (0x00151600, 0x00151734),
    (0x00151700, 0x00151a80),
    (0x001549b8, 0x00154a00),
    (0x00024c40, 0x00024e90),
    (0x00025480, 0x00025560),
    (0x00026c70, 0x00026d20),
    (0x00029070, 0x00029250),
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
        "scope": "read-only fixed ARM windows, canonical trusted image; firmware not executed",
        "manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "ranges": [[f"0x{x:08x}", f"0x{y:08x}"] for x, y in RANGES],
        "rows": rows,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
