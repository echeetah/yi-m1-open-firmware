#!/usr/bin/env python3
"""Exact-byte checks for the update RAM address and another direct writer."""

import argparse
import json
from pathlib import Path

from trusted_image import Image, sha


INSTRUCTIONS = {
    0x00024024: ("mov", "r1, #0x50000000"),
    0x0002408c: ("mov", "r1, #0x50000000"),
    0x00024090: ("bl", "#0x290d8"),
    0x000240c4: ("ldr", "r0, [r5, #8]"),
    0x000240cc: ("bl", "#0x254e8"),
    0x0002975c: ("mov", "r6, #0x50000000"),
    0x000299d8: ("mov", "r0, r6"),
    0x000299dc: ("mov", "r2, #0x30"),
    0x000299e0: ("bl", "#0x18dbb0"),
    0x000299fc: ("add", "r6, r6, #0x30"),
    0x0018dbcc: ("ldrb", "r3, [r1], #1"),
    0x0018dbd0: ("strb", "r3, [r0], #1"),
    0x0018dc08: ("ldm", "r1!, {r3, r5, ip, lr}"),
    0x0018dc0c: ("stm", "r0!, {r3, r5, ip, lr}"),
}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if args.out.exists():
        raise FileExistsError(args.out)
    im = Image()
    rows = []
    for address, expected in INSTRUCTIONS.items():
        row = im.disasm(address, address + 4)[0]
        assert (row["mnemonic"], row["operands"]) == expected, row
        rows.append(row)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "scope": "trusted image exact words; alternative RAM writer is conditional; no firmware execution",
        "manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "asserted_instructions": rows,
        "limitations": "numeric constant search cannot establish runtime ownership or all indirect accesses",
    }, indent=2) + "\n")
    print(f"verified {len(rows)} exact instructions")


if __name__ == "__main__":
    main()
