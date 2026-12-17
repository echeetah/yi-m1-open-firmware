#!/usr/bin/env python3
"""Exact-byte static assertions for the two update file registration routes."""

import argparse
import json
from pathlib import Path

from trusted_image import Image, sha


INSTRUCTIONS = {
    0x001549c0: ("ldr", "r4, [r0, #0x18]"),
    0x001549cc: ("ldr", "ip, [pc, #0xdc]"),
    0x001549d0: ("ldr", "lr, [pc, #0xdc]"),
    0x001549d4: ("stm", "sp, {r4, ip, lr}"),
    0x001549dc: ("bl", "#0x24c6c"),
    0x001549ec: ("ldr", "r4, [r0, #0x1c]"),
    0x001549f8: ("ldr", "ip, [pc, #0xb8]"),
    0x001549fc: ("b", "#0x1549d0"),
    0x00024c70: ("movs", "r1, r0"),
    0x00024c78: ("ldr", "r0, [pc, #0x230]"),
    0x00024c7c: ("mov", "r2, #0xc"),
    0x00024c80: ("b", "#0x24bfc"),
    0x00024bfc: ("bl", "#0x26c94"),
    0x00023fc8: ("push", "{r0, r1, r2, r4, r5, r6, lr}"),
    0x0002401c: ("ldr", "r0, [r4, #4]"),
    0x00024020: ("mov", "r2, #0x1000000"),
    0x00024024: ("mov", "r1, #0x50000000"),
    0x00024028: ("bl", "#0x2286c"),
    0x00024088: ("ldr", "r0, [r5, #4]"),
    0x0002408c: ("mov", "r1, #0x50000000"),
    0x00024090: ("bl", "#0x290d8"),
    0x000240c4: ("ldr", "r0, [r5, #8]"),
    0x000240cc: ("bl", "#0x254e8"),
    0x00151734: ("push", "{r4, r5, lr}"),
}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if args.out.exists():
        raise FileExistsError(args.out)
    im = Image()
    assert im.string(0x006b82e4) == "\\FIRMWARE.BIN"
    assert im.string(0x006b82f2) == "\\LENS_FW.lin"
    assert im.u32(0x00154ab0) == 0x006b82e4
    assert im.u32(0x00154ab4) == 0x00151734
    assert im.u32(0x00154ab8) == 0x006b82f2
    assert im.u32(0x00024eb0) == 0x00023fc8
    rows = []
    for addr, (mnemonic, operands) in INSTRUCTIONS.items():
        row = im.disasm(addr, addr + 4)[0]
        assert (row["mnemonic"], row["operands"]) == (mnemonic, operands), row
        rows.append(row)
    # The same aligned branch finder must recover a known direct call before
    # its negative result is interpreted for the bounded common handler.
    candidates = im.branch_candidates([0x000290d8, 0x0010f940])
    assert any(x["vma"] == "0x00024090" for x in candidates["0x000290d8"])
    common = im.disasm(0x00023fc8, 0x000240d0)
    direct_verifier_in_common = [x for x in common
        if x["vma"] in {r["vma"] for r in candidates["0x0010f940"]}]
    assert not direct_verifier_in_common
    result = {
        "scope": "trusted sections; exact instructions and bounded direct-branch search, no firmware execution",
        "trusted_manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "strings": [im.span(0x006b82e4, len("\\FIRMWARE.BIN") + 1),
                    im.span(0x006b82f2, len("\\LENS_FW.lin") + 1)],
        "literal_words": [im.span(a, 4) for a in
                          (0x00154ab0, 0x00154ab4, 0x00154ab8, 0x00024eb0)],
        "asserted_instructions": rows,
        "positive_control": "0x00024090 directly branches to 0x000290d8",
        "direct_verifier_branches_inside_0x23fc8_0x240d0": len(direct_verifier_in_common),
        "limitations": "indirect calls, callbacks, downstream tasks, and another parser are not excluded",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"verified {len(rows)} instructions; two paths; positive branch control; bounded negative")


if __name__ == "__main__":
    main()
