#!/usr/bin/env python3
"""Read-only, bounded byte assertions for the offline accessibility follow-up."""

import argparse
import json
import struct
from pathlib import Path

from trusted_image import BASES, Image, sha


CHECKS = {
    0x0001dc20: ("ldrh", "r0, [r4]"),
    0x0001ecf4: ("blx", "r2"),
    0x001499c4: ("ldr", "r0, [r5, #8]"),
    0x00149c24: ("ldr", "r2, [r0, #0x414]"),
    0x00149c2c: ("blx", "r2"),
    0x0018601c: ("ldr", "r2, [r7, #8]"),
    0x00186020: ("ldr", "r5, [pc, #0x290]"),
    0x001860c4: ("str", "r2, [r5]"),
    0x000ff27c: ("moveq", "r2, #1"),
    0x000ff280: ("movne", "r2, #2"),
    0x00185f74: ("ldr", "r1, [pc, #0x33c]"),
    0x00185fe4: ("bleq", "#0x14fe54"),
    0x00163e54: ("bl", "#0x273f0"),
    0x00150028: ("bl", "#0x163de8"),
    0x00150054: ("bl", "#0x273f0"),
    0x00163de4: ("bx", "lr"),
    0x0014f758: ("bx", "lr"),
    0x000b1a44: ("ldrb", "r1, [r2]"),
    0x000b1a4c: ("strb", "r1, [r0, #0xc]"),
    0x000b148c: ("ldr", "r6, [pc, #0x958]"),
    0x000b1650: ("ldrb", "r0, [r6, #0xc]"),
    0x000b1654: ("ldr", "r1, [pc, #0x7f4]"),
    0x00310d14: ("strb", "r0, [r1]"),
    0x000b07ac: ("strb", "r0, [r6, #0x1cc]"),
    0x000b0b0c: ("strbne", "r0, [r4, #0x1cc]"),
    0x000b0b1c: ("strb", "r0, [r5, #0xc]"),
    0x000f4f1c: ("strb", "r6, [r4, #0x1cc]"),
    0x002cd0f0: ("ldr", "r4, [pc, #0xfa0]"),
    0x002cd29c: ("strb", "r0, [r4, #0x1cc]"),
}

TARGET_WORDS = (0xc09cd0a8, 0xc09ccc58, 0xc14c8e00,
                0xc14c8dfc, 0xc14038e4, 0x001499bc)


def literal_loads(im, target):
    """ARM-aligned PC-relative immediate LDR candidates; no reachability claim."""
    b = im.blobs["text"]
    result = []
    for off in range(0, len(b) - 3, 4):
        w = struct.unpack_from("<I", b, off)[0]
        if (w >> 26) & 3 != 1 or (w >> 25) & 1 or not ((w >> 20) & 1):
            continue
        if (w >> 16) & 15 != 15 or not ((w >> 24) & 1):
            continue
        pc = BASES["text"] + off
        lit = pc + 8 + (1 if (w >> 23) & 1 else -1) * (w & 0xfff)
        try:
            if im.u32(lit) == target:
                result.append({"instruction": im.span(pc, 4),
                               "literal": im.span(lit, 4)})
        except ValueError:
            pass
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    im = Image()
    checks = {}
    for address, expected in CHECKS.items():
        row = im.disasm(address, address + 4)[0]
        actual = row["mnemonic"], row["operands"]
        assert actual == expected, (hex(address), actual, expected)
        checks[f"0x{address:08x}"] = row
    exact_words = {}
    for target in TARGET_WORDS:
        hits = []
        for name, blob in im.blobs.items():
            for off in range(0, len(blob) - 3, 4):
                if struct.unpack_from("<I", blob, off)[0] == target:
                    hits.append(im.span(BASES[name] + off, 4))
        exact_words[f"0x{target:08x}"] = hits
    result = {
        "scope": "canonical trusted sections; static bytes, aligned exact-word and ARM literal-load candidates; calculated pointers, aliases and other binaries excluded",
        "trusted_manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "assertions": checks,
        "data_initializer": im.span(0xc09cd0a8, 4),
        "screen_callback_pointer": im.span(0xc09ccc58 + 0x414, 4),
        "gui_input_dispatch_pointer": im.span(0xc09bbfd0, 4),
        "exact_aligned_words": exact_words,
        "literal_load_candidates": {
            f"0x{t:08x}": literal_loads(im, t)
            for t in (0xc09cd0a8, 0xc14c8e00)
        },
        "direct_branch_candidates": im.branch_candidates(
            [0x1dc18, 0x1499bc, 0x163de8, 0x273f0]
        ),
    }
    a.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({
        "assertions": len(checks),
        "exact_word_counts": {k: len(v) for k, v in exact_words.items()},
        "literal_load_counts": {k: len(v) for k, v in result["literal_load_candidates"].items()},
        "branch_candidate_counts": {k: len(v) for k, v in result["direct_branch_candidates"].items()},
    }))


if __name__ == "__main__":
    main()
