#!/usr/bin/env python3
"""Exact byte/instruction checks for the bounded accessibility listener trace."""

import argparse
import json
from pathlib import Path

from trusted_image import Image


EXPECTED = {
    0x1d3d6c: ("mov", "r0, #1"),
    0x1d3d70: ("strb", "r0, [r5, #0x74]"),
    0x1d3d74: ("ldr", "r0, [pc, #0x1b0]"),
    0x1d3d7c: ("str", "r0, [r5, #0x70]"),
    0x1d3d80: ("add", "r0, r5, #0x64"),
    0x1d3d84: ("bl", "#0x1def3c"),
    0x1d3d90: ("mov", "r1, #2"),
    0x1d3d94: ("strb", "r1, [r5, #0x88]"),
    0x1d3d98: ("ldr", "r1, [pc, #0x190]"),
    0x1d3d9c: ("add", "r0, r5, #0x78"),
    0x1d3da0: ("str", "r1, [r5, #0x84]"),
    0x1d3da4: ("bl", "#0x1def3c"),
    0x1d3db4: ("streq", "r1, [r5, #0x98]"),
    0x1d3dbc: ("streq", "r1, [r5, #0x9c]"),
    0x1d3dc0: ("bleq", "#0x1e6f94"),
    0x1def48: ("ldrb", "r0, [r7, #0x10]"),
    0x1def64: ("ldr", "r5, [pc, #0x194]"),
    0x1defb4: ("mov", "r0, r5"),
    0x1defb8: ("bl", "#0x1f09a8"),
    0x1e0824: ("ldr", "r5, [pc, #0x2e4]"),
    0x1e0834: ("ldrb", "r0, [r4, #0x10]"),
    0x1e0838: ("tst", "r0, r7"),
    0x1e083c: ("ldrne", "r2, [r4, #0xc]"),
    0x1e0848: ("blxne", "r2"),
    0x1e0704: ("bl", "#0x1e081c"),
    0x1e0718: ("ldrb", "r1, [r4, #0xc]"),
    0x1e0720: ("bl", "#0x1e081c"),
    0x1df46c: ("ldrb", "r0, [sl, #0xe]"),
    0x1df470: ("strh", "r0, [r7, #0xc]"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        raise FileExistsError(args.out)
    image = Image()
    checks = []
    for address, wanted in EXPECTED.items():
        row = image.disasm(address, address + 4)[0]
        actual = row["mnemonic"], row["operands"]
        assert actual == wanted, (hex(address), actual, wanted)
        checks.append({"vma": row["vma"], "bytes_hex": row["bytes_hex"],
                       "mnemonic": actual[0], "operands": actual[1]})
    literals = {f"0x{address:08x}": f"0x{image.u32(address):08x}"
                for address in (0x1d3f20, 0x1d3f2c, 0x1d3f30, 0x1d3f34,
                                0x1df100, 0x1e0b10)}
    assert literals == {
        "0x001d3f20": "0xc14545ac",
        "0x001d3f2c": "0x001d5718",
        "0x001d3f30": "0x001da4c0",
        "0x001d3f34": "0x001d5688",
        "0x001df100": "0xc14575f4",
        "0x001e0b10": "0xc14575f4",
    }
    direct = image.branch_candidates((0x1def3c,))["0x001def3c"]
    assert {r["vma"] for r in direct} == {"0x001d3d84", "0x001d3da4"}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "scope": "exact trusted-image instruction/literal checks, direct ARM branch candidates only",
        "status": "passed",
        "instruction_checks": checks,
        "literals": literals,
        "direct_branches_to_registration": direct,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
