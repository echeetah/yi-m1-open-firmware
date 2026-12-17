#!/usr/bin/env python3
"""Check byte-exact control-flow landmarks in the bounded storage inquiry."""

import argparse
import json
from pathlib import Path

from trusted_image import Image, sha


CHECKS = {
    0x00027488: ("bl", "#0x27308"),
    0x00027548: ("b", "#0x27234"),
    0x0002737c: ("bl", "#0x19b6b4"),
    0x000273ec: ("b", "#0x272ec"),
    0x00027234: ("mov", "r0, #1"),
    0x00027238: ("pop", "{r4, r5, r6, r7, sl, pc}"),
    0x0019b6c8: ("bl", "#0x19ccf8"),
    0x0019cd70: ("bl", "#0x1f2ab4"),
    0x001f2b50: ("bl", "#0x1d976c"),
    0x001d976c: ("ldr", "r2, [pc, #0x1c4]"),
    0x001d9770: ("mov", "r1, #0x1b"),
    0x001d9774: ("b", "#0x1da198"),
    0x00163de4: ("bx", "lr"),
    0x0014f758: ("bx", "lr"),
}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    im = Image()
    rows = {}
    for address, expected in CHECKS.items():
        row = im.disasm(address, address + 4)[0]
        actual = (row["mnemonic"], row["operands"])
        assert actual == expected, (hex(address), actual, expected)
        rows[row["vma"]] = row
    result = {
        "scope": "static bounded control-flow landmarks; no transitive closure or firmware execution",
        "trusted_manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "assertions": rows,
        "event_type_literal": im.span(0x001d9938, 4),
        "direct_branch_candidates": im.branch_candidates([0x27308, 0x27234]),
    }
    a.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"assertions": len(rows)}))


if __name__ == "__main__":
    main()
