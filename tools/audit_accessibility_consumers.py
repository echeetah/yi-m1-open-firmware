#!/usr/bin/env python3
"""Focused address/branch controls for the offline accessibility consumer trace."""

import argparse
import json
import struct
from pathlib import Path

from trusted_image import BASES, Image


INSTRUCTIONS = {
    0x001d976c: ("ldr", "r2, [pc, #0x1c4]"),
    0x001d9770: ("mov", "r1, #0x1b"),
    0x001d9774: ("b", "#0x1da198"),
    0x001da250: ("bl", "#0x1dc9cc"),
    0x001da264: ("strb", "r7, [r5, #0x22c]"),
    0x001da268: ("str", "sl, [r5, #0x230]"),
    0x001da270: ("bl", "#0x1ddfd0"),
    0x001ddf8c: ("blx", "r2"),
    0x001ddfe8: ("bl", "#0x1f0c10"),
    0x001de0b4: ("bl", "#0x1f09a8"),
    0x001de0bc: ("bl", "#0x1f0c10"),
    0x001de25c: ("bl", "#0x1df380"),
    0x001de2ac: ("ldr", "r2, [r0, #0xc]"),
    0x001de2b0: ("ldr", "r0, [r0, #8]"),
    0x001de2b8: ("blx", "r2"),
    0x001f0bbc: ("cmp", "r0, #0"),
    0x001f0c10: ("push", "{r4, r5, r6, lr}"),
    0x001f0c88: ("mov", "r0, #0"),
    0x001f0cc8: ("mov", "r0, #1"),
    0x001f2378: ("str", "r4, [r4, #8]"),
    0x001f237c: ("str", "r0, [r4, #0xc]"),
    0x001f1c00: ("add", "r0, r6, #0x10"),
    0x001f1c04: ("bl", "#0x1d9560"),
    0x001d95cc: ("stmeq", "r5, {r0, r1, r2, r4, r6}"),
    0x001f1ba8: ("add", "pc, pc, r1, lsl #2"),
    0x001f21b4: ("ldr", "r0, [r5, #0x24]"),
    0x001f21d8: ("tst", "r0, #0x10"),
    0x001f2204: ("ldr", "r1, [pc, #0x1c0]"),
    0x001f2294: ("bl", "#0x19f718"),
    0x0019f728: ("ldr", "r0, [pc, #0x1c]"),
    0x0019f730: ("ldr", "r4, [r0, #4]"),
    0x0019f7a4: ("blxne", "r4"),
    0x001de328: ("bl", "#0x1de270"),
    0x001df47c: ("bl", "#0x1e0734"),
    0x001e0738: ("str", "r2, [r0, #0x1c]"),
    0x001e074c: ("b", "#0x1d3468"),
    0x001d34d8: ("bl", "#0x1f0a30"),
    0x001e0704: ("bl", "#0x1e081c"),
    0x001e070c: ("bl", "#0x1df314"),
    0x001e083c: ("ldrne", "r2, [r4, #0xc]"),
    0x001e0848: ("blxne", "r2"),
    0x001df358: ("bl", "#0x202174"),
    0x001df374: ("bleq", "#0x1c4b80"),
    0x0020220c: ("blx", "r2"),
    0x00202234: ("blx", "r2"),
    0x001c4c1c: ("bl", "#0x1c3d78"),
    0x001c4c48: ("bl", "#0x1c34e8"),
}


def aligned_literals(image, value):
    needle = struct.pack("<I", value)
    out = []
    for name, blob in image.blobs.items():
        base = BASES[name]
        for offset in range(0, len(blob) - 3, 4):
            if blob[offset:offset + 4] == needle:
                out.append({"section": name, "vma": f"0x{base+offset:08x}",
                            "decoded_file_offset": f"0x{offset:08x}"})
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    if a.out.exists():
        raise FileExistsError(a.out)
    image = Image()
    assertions = []
    for address, expected in INSTRUCTIONS.items():
        row = image.disasm(address, address + 4)[0]
        actual = (row["mnemonic"], row["operands"])
        assert actual == expected, (hex(address), actual, expected)
        assertions.append({"vma": f"0x{address:08x}", "bytes": row["bytes_hex"],
                           "mnemonic": actual[0], "operands": actual[1]})
    assert image.u32(0x001d9938) == 0x1006
    table = list(struct.unpack("<8H", image.read(0x1f1bac, 16)))
    targets = [0x1f1bb0 + 4 * x for x in table]
    assert targets[6] == 0x1f21b4
    assert image.u32(0x1f23fc) == 0x1f1b4c
    assert image.u32(0x1f23cc) == 0x2306
    assert image.u32(0x1e076c) == 0x1e06dc
    assert image.u32(0x1e0770) == 0x7530
    literals = {f"0x{value:08x}": aligned_literals(image, value)
                for value in (0xC1568DCC, 0xC1559DB8, 0x001DA198, 0x001DE2B8)}
    assert any(x["vma"] == "0x001f2bc4" for x in literals["0xc1568dcc"])
    result = {"scope": "canonical trusted sections, aligned exact-value occurrences; \
not exhaustive indirect dataflow", "instruction_assertions": assertions,
              "literal_positive_control": "0x001f2bc4 stores 0xc1568dcc",
              "literal_matches": literals,
              "dispatch_0x1000_to_0x1007": [
                  {"event": f"0x{0x1000+i:04x}", "halfword": f"0x{v:04x}",
                   "target": f"0x{targets[i]:08x}"}
                  for i, v in enumerate(table)],
              "callback_literal_at_0x1f23fc": "0x001f1b4c",
              "queued_event_literal_at_0x1f23cc": "0x2306",
              "request_callback_literal_at_0x1e076c": "0x001e06dc",
              "request_code_literal_at_0x1e0770": "0x7530",
              "status": "passed"}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
