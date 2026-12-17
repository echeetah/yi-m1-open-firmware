#!/usr/bin/env python3
"""Bounded read-only scan for direct ARM constants naming the update RAM window."""

import argparse
import json
import struct
from pathlib import Path

from trusted_image import BASES, Image, sha


TARGETS = (0x50000000,)


def ror32(value, bits):
    return ((value >> bits) | (value << (32 - bits))) & 0xffffffff if bits else value


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if args.out.exists():
        raise FileExistsError(args.out)
    im = Image()
    rows = []
    text = im.blobs["text"]
    for offset in range(0, len(text) - 3, 4):
        word = struct.unpack_from("<I", text, offset)[0]
        if (word >> 25) & 7 != 1:
            continue
        immediate = ror32(word & 0xff, ((word >> 8) & 0xf) * 2)
        if immediate not in TARGETS:
            continue
        address = BASES["text"] + offset
        row = im.disasm(address, address + 4)[0]
        row["decoded_immediate"] = f"0x{immediate:08x}"
        rows.append(row)
    assert any(r["vma"] == "0x00024024" and r["decoded_immediate"] == "0x50000000" for r in rows)
    assert any(r["vma"] == "0x0002408c" and r["decoded_immediate"] == "0x50000000" for r in rows)
    exact_words = []
    for name, blob in im.blobs.items():
        for target in TARGETS:
            needle = struct.pack("<I", target)
            start = 0
            while (offset := blob.find(needle, start)) >= 0:
                exact_words.append(dict(section=name, vma=f"0x{BASES[name]+offset:08x}",
                                        decoded_file_offset=f"0x{offset:08x}",
                                        target=f"0x{target:08x}", aligned=offset % 4 == 0))
                start = offset + 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "scope": "canonical trusted sections; A32 data-processing immediate encoding plus exact little-endian words; indirect/computed values excluded",
        "manifest_sha256": sha((im.directory / "MANIFEST.json").read_bytes()),
        "tool_sha256": sha(Path(__file__).read_bytes()),
        "positive_controls": ["0x00024024", "0x0002408c"],
        "encoded_immediate_rows": rows,
        "exact_word_rows": exact_words,
    }, indent=2) + "\n")
    print(f"encoded_immediates={len(rows)} exact_words={len(exact_words)}")


if __name__ == "__main__":
    main()
